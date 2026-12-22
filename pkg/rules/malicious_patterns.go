/*
Copyright 2025 Hare Krishna Rai

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package rules

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/harekrishnarai/flowlyt/v2/pkg/analysis/jobgraph"
	"github.com/harekrishnarai/flowlyt/v2/pkg/linenum"
	"github.com/harekrishnarai/flowlyt/v2/pkg/parser"
)

// checkCurlPipeToShell checks for curl/wget piped to shell commands
func checkCurlPipeToShell(workflow parser.WorkflowFile) []Finding {
	var findings []Finding

	// Regular expression to match curl/wget piped to bash/sh/zsh
	re := regexp.MustCompile(`(?i)(curl|wget).*\s*\|\s*(bash|sh|zsh)`)

	// Create line mapper for improved line number detection
	lineMapper := linenum.NewLineMapper(workflow.Content)

	for jobName, job := range workflow.Workflow.Jobs {
		for _, step := range job.Steps {
			if step.Run == "" {
				continue
			}

			if re.MatchString(step.Run) {
				// Use the new line mapper to find accurate line numbers
				pattern := linenum.FindPattern{
					Key:   "run",
					Value: step.Run,
				}
				lineResult := lineMapper.FindLineNumber(pattern)

				lineNumber := 0
				if lineResult != nil {
					lineNumber = lineResult.LineNumber
				}

				finding := Finding{
					RuleID:      "MALICIOUS_CURL_PIPE_BASH",
					RuleName:    "Curl Pipe to Shell",
					Description: "Command downloads and executes code directly from the internet, which can be a security risk",
					Severity:    High,
					Category:    MaliciousPattern,
					FilePath:    workflow.Path,
					JobName:     jobName,
					StepName:    step.Name,
					Evidence:    step.Run,
					LineNumber:  lineNumber,
					Remediation: "Download the script first, verify its contents, and then execute it separately",
				}

				// Enhance with context information
				finding = enhanceFindingWithContext(finding, workflow, job)
				findings = append(findings, finding)
			}
		}
	}

	return findings
}

// checkBase64DecodeExecution checks for base64 decode piped to shell commands
func checkBase64DecodeExecution(workflow parser.WorkflowFile) []Finding {
	var findings []Finding

	// Regular expression to match base64 decode piped to execution
	re := regexp.MustCompile(`(?i)(base64\s*-d|base64\s*--decode|base64\s*-D).*\s*\|\s*(bash|sh|zsh|eval)`)

	for jobName, job := range workflow.Workflow.Jobs {
		for _, step := range job.Steps {
			if step.Run == "" {
				continue
			}

			if re.MatchString(step.Run) {
				// Use the helper function for line number detection
				lineNumber := findLineNumberWithMapper(workflow, step.Name, step.Run)

				finding := Finding{
					RuleID:      "MALICIOUS_BASE64_DECODE",
					RuleName:    "Base64 Decode Execution",
					Description: "Command decodes and executes base64 encoded data, which can hide malicious code",
					Severity:    Critical,
					Category:    ShellObfuscation,
					FilePath:    workflow.Path,
					JobName:     jobName,
					StepName:    step.Name,
					Evidence:    step.Run,
					LineNumber:  lineNumber,
					Remediation: "Avoid executing encoded commands. If necessary, decode to a file, verify content, then execute",
				}

				// Enhance with context information
				finding = enhanceFindingWithContext(finding, workflow, job)
				findings = append(findings, finding)
			}
		}
	}

	return findings
}

// Every alternative must require one of the associated lowercase literals.
var exfilPatterns = []anchoredPattern{
	{regexp.MustCompile(`(?i)(ngrok|serveo|pagekite|localtunnel|expose|cloudflared)\b`),
		[]string{"ngrok", "serveo", "pagekite", "localtunnel", "expose", "cloudflared"}},
	{regexp.MustCompile(`(?i)(^|[;&|]\s*)(lt\s+--port|bore\s+local)\b`),
		[]string{"--port", "bore"}},
	{regexp.MustCompile(`(?i)\|\s*(xxd|hexdump|base32|jq\s+-sRr\s+@uri)\b[^|]*\|\s*(curl|wget|nc)\b`),
		[]string{"xxd", "hexdump", "base32", "@uri"}},
	{regexp.MustCompile(`(?i)curl\s+.*\-d.*(\$(?:{[A-Za-z0-9_]+}|\([A-Za-z0-9_]+\)|[A-Za-z0-9_]+)|secrets\.|env\.)`),
		[]string{"curl"}},
	{regexp.MustCompile(`(?i)(env|printenv|set|secrets).*(\||>).*curl`),
		[]string{"curl"}},
	{regexp.MustCompile(`(?i)(echo|\$\{\{).*secrets.*>.*(\.txt|\.json)`),
		[]string{"secrets"}},
	{regexp.MustCompile(`(?i)(curl|wget|nc)\s+.*\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}(:[0-9]{2,5})?\b`),
		[]string{"curl", "wget", "nc"}},
	{regexp.MustCompile(`(?i)(?:^|[^\w.-])(dig|nslookup|host)\s+.*(\$(?:{[A-Za-z0-9_]+}|\([A-Za-z0-9_]+\)|[A-Za-z0-9_]+)|secrets\.|env\.)`),
		[]string{"dig", "nslookup", "host"}},
	{regexp.MustCompile(`(?i)(\$GITHUB_TOKEN|\$\{\{ *secrets\.GITHUB_TOKEN *\}\}|\$\{\{ *secrets\.[^\}]+ *\}\}).*\|\s*(curl|wget|nc|bash)`),
		[]string{"github_token", "secrets."}},
	{regexp.MustCompile(`(?i)(cat|type|head|tail)\s+.*\.(npmrc|env|config|secret|token|key|pem|p12|pfx).*\|\s*(curl|wget|nc)`),
		[]string{"|"}},
	{regexp.MustCompile(`(?i)base64.*\|\s*curl`), []string{"base64"}},
	{regexp.MustCompile(`(?i)(bash -i >& |nc -e |python -c ['"]import socket,subprocess,os)`),
		[]string{"bash -i", "nc -e", "import socket"}},
}

var exfilHost = anchoredPattern{
	regexp.MustCompile(`(?i)^(?:[a-z0-9_-]+\.)*(?:(?:webhook|paste|bin|dump|collect|exfil|c2|attacker|command)\.(?:com|net|org|io|me)|webhook\.site|requestbin\.com|pipedream\.net|hookbin\.com|beeceptor\.com)\.?$`),
	[]string{"webhook.", "paste.", "bin.", "dump.", "collect.", "exfil.", "c2.", "attacker.", "command.",
		"requestbin.com", "pipedream.net", "hookbin.com", "beeceptor.com"},
}

// Match the destination, not an unrelated URL's path, userinfo or query.
func hasExfilHost(text string) bool {
	for token := range strings.FieldsFuncSeq(text, func(r rune) bool {
		return strings.ContainsRune(" \t\r\n\"'`;()<>|", r)
	}) {
		if key, value, ok := strings.Cut(token, "="); ok && !strings.ContainsAny(key, "/?") {
			token = value
		}
		if !strings.Contains(token, "://") && !strings.HasPrefix(token, "//") {
			token = "//" + token
		}
		target, err := url.Parse(token)
		if err == nil && exfilHost.re.MatchString(target.Hostname()) {
			return true
		}
	}
	return false
}

var scriptArgs = regexp.MustCompile(`(?im)\b(?:bash|sh|cmd|powershell|pwsh)\b[^\n;|]*?\.(?:sh|ps1|bat|cmd)\b([^\n;|]*)`)
var credentialArg = regexp.MustCompile(`(?i)token|secret|password|passwd|credential|api_key|private_key|access_key|^pat$`)

// A script receiving a build path or version is not a data transfer. Keep
// credential arguments, including aliases bound at step, job or workflow level.
func hasExfiltration(text string, env ...map[string]string) bool {
	if text == "" {
		return false
	}
	lower := strings.ToLower(text)
	// Long s and Kelvin sign also fold to ASCII in case-insensitive RE2.
	unicodeFold := strings.ContainsAny(text, "ſK")
	if (unicodeFold || exfilHost.mayMatch(lower)) && hasExfilHost(text) {
		return true
	}
	if strings.Contains(text, "$") && strings.Contains(lower, ".") {
		for _, call := range scriptArgs.FindAllStringSubmatch(text, -1) {
			if len(namedSecrets(call[1])) != 0 || strings.Contains(call[1], "github.token") {
				return true
			}
			for _, ref := range envUse.FindAllStringSubmatch(call[1], -1) {
				if credentialArg.MatchString(ref[1]) {
					return true
				}
				for _, scope := range env {
					if value, ok := scope[ref[1]]; ok {
						if len(namedSecrets(value)) != 0 || strings.Contains(value, "github.token") {
							return true
						}
						break
					}
				}
			}
		}
	}
	for _, pattern := range exfilPatterns {
		if (unicodeFold || pattern.mayMatch(lower)) && pattern.re.MatchString(text) {
			return true
		}
	}
	return false
}

func checkDataExfiltration(workflow parser.WorkflowFile) []Finding {
	var findings []Finding
	for jobName, job := range workflow.Workflow.Jobs {
		for _, step := range job.Steps {
			if step.Run == "" {
				continue
			}

			if hasExfiltration(step.Run, step.Env, job.Env, workflow.Workflow.Env) {
				lineNumber := locateRunBlock(linenum.NewLineMapper(workflow.Content), step.Run)

				findings = append(findings, Finding{
					RuleID:      "MALICIOUS_DATA_EXFILTRATION",
					RuleName:    "Suspicious Data Exfiltration",
					Description: "Command potentially exfiltrates secrets or sensitive data to external servers",
					Severity:    Critical,
					Category:    MaliciousPattern,
					FilePath:    workflow.Path,
					JobName:     jobName,
					StepName:    step.Name,
					Evidence:    step.Run,
					LineNumber:  lineNumber,
					Remediation: "Review and remove suspicious commands that may send sensitive data to external locations",
				})
			}
		}

		// Also check env section for suspicious values
		if job.Env != nil {
			// job.Env is already map[string]string, so we can directly iterate
			for key, value := range job.Env {
				if hasExfiltration(value) {
					// Find the line number for this environment variable
					lineNumber := findLineNumberWithMapper(workflow, key+":", value)

					findings = append(findings, Finding{
						RuleID:      "MALICIOUS_DATA_EXFILTRATION",
						RuleName:    "Suspicious Data Exfiltration in Environment Variable",
						Description: "Environment variable contains suspicious exfiltration pattern",
						Severity:    Critical,
						Category:    MaliciousPattern,
						FilePath:    workflow.Path,
						JobName:     jobName,
						Evidence:    key + ": " + value,
						LineNumber:  lineNumber,
						Remediation: "Review and remove suspicious environment variable values",
					})
				}
			}
		}
	}

	// Also check workflow-level env
	if workflow.Workflow.Env != nil {
		// workflow.Workflow.Env is already map[string]string, so we can directly iterate
		for key, value := range workflow.Workflow.Env {
			if hasExfiltration(value) {
				// Find the line number for this environment variable
				lineNumber := findLineNumberWithMapper(workflow, key+":", value)

				findings = append(findings, Finding{
					RuleID:      "MALICIOUS_DATA_EXFILTRATION",
					RuleName:    "Suspicious Data Exfiltration in Workflow Environment",
					Description: "Workflow environment variable contains suspicious exfiltration pattern",
					Severity:    Critical,
					Category:    MaliciousPattern,
					FilePath:    workflow.Path,
					Evidence:    key + ": " + value,
					LineNumber:  lineNumber,
					Remediation: "Review and remove suspicious environment variable values",
				})
			}
		}
	}

	return findings
}

// checkDangerousWriteOperations checks for dangerous write operations on GitHub environment variables
func checkDangerousWriteOperations(workflow parser.WorkflowFile) []Finding {
	var findings []Finding
	seen := make(map[string]bool)

	lineMapper := linenum.NewLineMapper(workflow.Content)

	// Patterns that indicate dangerous writes to GitHub environment variables.
	// Only flag expression interpolation (${{ ... }}) which can contain attacker-controlled
	// values from PR titles, branch names, issue bodies, etc.
	dangerousPatterns := []*regexp.Regexp{
		regexp.MustCompile(`echo\s+.*\$\{\{[^}]*\}\}.*>>\s*\$GITHUB_OUTPUT`),
		regexp.MustCompile(`echo\s+.*\$\{\{[^}]*\}\}.*>>\s*\$GITHUB_ENV`),
		regexp.MustCompile(`printf\s+.*\$\{\{[^}]*\}\}.*>>\s*\$GITHUB_OUTPUT`),
		regexp.MustCompile(`printf\s+.*\$\{\{[^}]*\}\}.*>>\s*\$GITHUB_ENV`),
	}

	for jobName, job := range workflow.Workflow.Jobs {
		for _, step := range job.Steps {
			if step.Run == "" {
				continue
			}

			for i, pattern := range dangerousPatterns {
				if pattern.MatchString(step.Run) {
					lineResult := lineMapper.FindLineNumber(linenum.FindPattern{
						Key:   "run",
						Value: step.Run,
					})

					lineNumber := 0
					if lineResult != nil {
						lineNumber = lineResult.LineNumber
					}

					dedupKey := fmt.Sprintf("%s:%d:%d", workflow.Path, lineNumber, i)
					if seen[dedupKey] {
						continue
					}
					seen[dedupKey] = true

					findings = append(findings, Finding{
						RuleID:      "DANGEROUS_WRITE_OPERATION",
						RuleName:    "Dangerous Write Operation",
						Description: "Direct writes to $GITHUB_OUTPUT or $GITHUB_ENV can lead to command injection vulnerabilities",
						Severity:    Critical,
						Category:    InjectionAttack,
						FilePath:    workflow.Path,
						JobName:     jobName,
						StepName:    step.Name,
						Evidence:    strings.TrimSpace(step.Run),
						LineNumber:  lineNumber,
						Remediation: "Use GitHub's recommended secure methods: echo \"name=value\" >> $GITHUB_OUTPUT or use multiline values with EOF delimiters",
					})
				}
			}
		}
	}

	return findings
}

// checkUnsecureCommandsEnabled checks for ACTIONS_ALLOW_UNSECURE_COMMANDS environment variable
func checkUnsecureCommandsEnabled(workflow parser.WorkflowFile) []Finding {
	var findings []Finding

	lineMapper := linenum.NewLineMapper(workflow.Content)

	// Check global env
	for key, value := range workflow.Workflow.Env {
		if strings.EqualFold(key, "ACTIONS_ALLOW_UNSECURE_COMMANDS") {
			if value == "true" || value == "1" {
				lineResult := lineMapper.FindLineNumber(linenum.FindPattern{
					Key:   key,
					Value: value,
				})

				lineNumber := 0
				if lineResult != nil {
					lineNumber = lineResult.LineNumber
				}

				findings = append(findings, Finding{
					RuleID:      "UNSECURE_COMMANDS_ENABLED",
					RuleName:    "Unsecure Commands Enabled",
					Description: "ACTIONS_ALLOW_UNSECURE_COMMANDS is deprecated and enables dangerous workflow commands",
					Severity:    High,
					Category:    Misconfiguration,
					FilePath:    workflow.Path,
					JobName:     "",
					StepName:    "",
					Evidence:    fmt.Sprintf("%s: %s", key, value),
					LineNumber:  lineNumber,
					Remediation: "Remove ACTIONS_ALLOW_UNSECURE_COMMANDS and use secure alternatives for workflow commands",
				})
			}
		}
	}

	// Check job-level env
	for jobName, job := range workflow.Workflow.Jobs {
		for key, value := range job.Env {
			if strings.EqualFold(key, "ACTIONS_ALLOW_UNSECURE_COMMANDS") {
				if value == "true" || value == "1" {
					lineResult := lineMapper.FindLineNumber(linenum.FindPattern{
						Key:   key,
						Value: value,
					})

					lineNumber := 0
					if lineResult != nil {
						lineNumber = lineResult.LineNumber
					}

					findings = append(findings, Finding{
						RuleID:      "UNSECURE_COMMANDS_ENABLED",
						RuleName:    "Unsecure Commands Enabled",
						Description: "ACTIONS_ALLOW_UNSECURE_COMMANDS is deprecated and enables dangerous workflow commands",
						Severity:    High,
						Category:    Misconfiguration,
						FilePath:    workflow.Path,
						JobName:     jobName,
						StepName:    "",
						Evidence:    fmt.Sprintf("%s: %s", key, value),
						LineNumber:  lineNumber,
						Remediation: "Remove ACTIONS_ALLOW_UNSECURE_COMMANDS and use secure alternatives for workflow commands",
					})
				}
			}
		}

		// Check step-level env
		for _, step := range job.Steps {
			for key, value := range step.Env {
				if strings.EqualFold(key, "ACTIONS_ALLOW_UNSECURE_COMMANDS") {
					if value == "true" || value == "1" {
						lineResult := lineMapper.FindLineNumber(linenum.FindPattern{
							Key:   key,
							Value: value,
						})

						lineNumber := 0
						if lineResult != nil {
							lineNumber = lineResult.LineNumber
						}

						findings = append(findings, Finding{
							RuleID:      "UNSECURE_COMMANDS_ENABLED",
							RuleName:    "Unsecure Commands Enabled",
							Description: "ACTIONS_ALLOW_UNSECURE_COMMANDS is deprecated and enables dangerous workflow commands",
							Severity:    High,
							Category:    Misconfiguration,
							FilePath:    workflow.Path,
							JobName:     jobName,
							StepName:    step.Name,
							Evidence:    fmt.Sprintf("%s: %s", key, value),
							LineNumber:  lineNumber,
							Remediation: "Remove ACTIONS_ALLOW_UNSECURE_COMMANDS and use secure alternatives for workflow commands",
						})
					}
				}
			}
		}
	}

	return findings
}

var shellVariable = regexp.MustCompile(`\$\{?[A-Za-z_][A-Za-z0-9_]*`)

// dangerousCmdRe matches commands where unquoted variables cause real harm.
var dangerousCmdRe = regexp.MustCompile(
	`^\s*(?:sudo\s+)?(rm|cp|mv|mkdir|chmod|chown|ln|find|rsync|tar|zip|unzip|eval|curl|wget)\b`)

// A quoted variable can still control the entire download destination.
var dynamicURL = regexp.MustCompile(`^(?:sudo\s+)?(?:curl|wget)\s+(?:[^\n]*\s)?"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?"(?:\s|$)`)

// Only direct word parts split. "$DIR/prefix-$VERSION" has one quoted part,
// whereas "$DIR"/$VERSION still has an exposed expansion.
func hasUnquotedVariable(line string) bool {
	parsed, exposed := false, false
	jobgraph.WalkShell(line, func(_ *syntax.Stmt, call *syntax.CallExpr, _ string) {
		parsed = true
		for _, word := range call.Args {
			for _, part := range word.Parts {
				if _, ok := part.(*syntax.ParamExp); ok {
					exposed = true
				}
			}
		}
	})
	return exposed || !parsed
}

// safeCmdRe matches commands where word splitting is harmless.
var safeCmdRe = regexp.MustCompile(`^\s*(echo|printf|cat)\b`)

var rootRemoval = regexp.MustCompile(`\brm\s+(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)(?:\s+-\S+)*\s+["']?/+(?:\*+|[$][^/\s]*)?["']?(?:[\s;|&]|$)`)

// Check operands rather than treating every absolute path as the filesystem root.
func removesRoot(run string) bool {
	if !strings.Contains(run, "rm") || !strings.Contains(run, "/") {
		return false
	}
	parsed, found := false, false
	jobgraph.WalkShell(run, func(_ *syntax.Stmt, call *syntax.CallExpr, _ string) {
		parsed = true
		if found || len(call.Args) < 2 {
			return
		}
		switch call.Args[0].Lit() {
		case "sudo", "command", "env", "rm", "/bin/rm", "/usr/bin/rm":
		case "bash", "sh", "zsh":
			found = rootRemoval.MatchString(run[call.Pos().Offset():call.End().Offset()])
			return
		default:
			return
		}
		rm, recursive, options := false, false, true
		for _, arg := range call.Args {
			word := strings.Trim(run[arg.Pos().Offset():arg.End().Offset()], `"'`)
			if !rm {
				rm = word == "rm" || strings.HasSuffix(word, "/rm")
				continue
			}
			if options && strings.HasPrefix(word, "-") {
				options = word != "--"
				recursive = recursive || word == "--recursive" || (!strings.HasPrefix(word, "--") && strings.ContainsAny(word, "rR"))
				continue
			}
			if rest, ok := strings.CutPrefix(word, "/"); ok && recursive {
				rest = strings.TrimLeft(rest, "/")
				if rest == "" || rest == "*" || rest == "**" || strings.HasPrefix(rest, "$") {
					found = true
					return
				}
			}
		}
	})
	return found || (!parsed && rootRemoval.MatchString(run))
}

var shellIssues = []struct {
	match       func(string) bool
	description string
	remediation string
	severity    Severity
}{
	{
		match:       removesRoot,
		description: "Dangerous recursive removal targeting the root directory",
		remediation: "Remove only a specific, validated directory and guard against empty path variables.",
		severity:    Critical,
	},
	{
		match:       jobgraph.HasShellEval,
		description: "Use of eval can lead to code injection vulnerabilities",
		remediation: "Avoid using eval; use safer alternatives for dynamic command execution",
		severity:    High,
	},
	{
		match:       regexp.MustCompile(`\|\s*(sh|bash|zsh)\s*$`).MatchString,
		description: "Piping to shell can execute arbitrary commands",
		remediation: "Avoid piping untrusted input to shell interpreters",
		severity:    High,
	},
	{
		match:       regexp.MustCompile(`wget\s+[^|]*\s*\|\s*sudo`).MatchString,
		description: "Downloading and executing content with sudo privileges is dangerous",
		remediation: "Download files first, verify their integrity, then execute with minimal privileges",
		severity:    Critical,
	},
	{
		match:       regexp.MustCompile(`curl\s+[^|]*\s*\|\s*sudo`).MatchString,
		description: "Downloading and executing content with sudo privileges is dangerous",
		remediation: "Download files first, verify their integrity, then execute with minimal privileges",
		severity:    Critical,
	},
}

func checkShellScriptIssues(workflow parser.WorkflowFile) []Finding {
	var findings []Finding
	lineMapper := linenum.NewLineMapper(workflow.Content)
	for jobName, job := range workflow.Workflow.Jobs {
		for _, step := range job.Steps {
			if step.Run == "" {
				continue
			}

			for _, issue := range shellIssues {
				if issue.match(step.Run) {
					// For multi-line run blocks the generic `run: |` fallback
					// always resolves to the first such key in the file,
					// misattributing findings to the wrong step.  Use the first
					// non-empty content line instead so each step maps to its
					// own location in the file.
					runPattern := linenum.FindPattern{Key: "run", Value: step.Run}
					if strings.Contains(step.Run, "\n") {
						for _, l := range strings.Split(step.Run, "\n") {
							if trimmed := strings.TrimSpace(l); trimmed != "" {
								runPattern = linenum.FindPattern{Value: trimmed}
								break
							}
						}
					}
					lineResult := lineMapper.FindLineNumber(runPattern)

					lineNumber := 0
					if lineResult != nil {
						lineNumber = lineResult.LineNumber
					}

					findings = append(findings, Finding{
						RuleID:      "SHELL_SCRIPT_ISSUES",
						RuleName:    "Shell Script Security Issues",
						Description: issue.description,
						Severity:    issue.severity,
						Category:    MaliciousPattern,
						FilePath:    workflow.Path,
						JobName:     jobName,
						StepName:    step.Name,
						Evidence:    strings.TrimSpace(step.Run),
						LineNumber:  lineNumber,
						Remediation: issue.remediation,
					})
				}
			}

			// --- Dedicated unquoted-variable check ---
			// Suppression is position-based: safe commands (echo, printf, cat) are
			// never flagged; dangerous commands (rm, cp, curl, etc.) are always flagged
			// regardless of whether the variable was locally assigned. A locally-assigned
			// variable in a dangerous position (e.g. rm -rf $DIR) is still a real risk.

			// Scan per-line for unquoted vars in dangerous positions.
			for _, line := range strings.Split(step.Run, "\n") {
				trimmed := strings.TrimSpace(line)
				if trimmed == "" || strings.HasPrefix(trimmed, "#") {
					continue // skip blank lines and comments
				}
				// Skip lines where the command is safe (echo, printf, cat).
				if safeCmdRe.MatchString(trimmed) {
					continue
				}
				// Only flag if the line is in a dangerous command position.
				isDangerous := dangerousCmdRe.MatchString(trimmed) ||
					strings.Contains(trimmed, "bash -c") ||
					strings.Contains(trimmed, "sh -c")
				if !isDangerous {
					continue
				}
				if !shellVariable.MatchString(trimmed) {
					continue
				}
				description := "Unquoted variable usage may lead to word splitting and pathname expansion"
				remediation := `Quote variables: "$VAR" instead of $VAR`
				if !hasUnquotedVariable(trimmed) {
					if !dynamicURL.MatchString(trimmed) {
						continue
					}
					description = "A variable controls a network command argument even though it is quoted"
					remediation = "Validate the destination and restrict allowed protocols and hosts."
				}
				lineResult := lineMapper.FindLineNumber(linenum.FindPattern{Value: trimmed})
				lineNumber := 0
				if lineResult != nil {
					lineNumber = lineResult.LineNumber
				}
				findings = append(findings, Finding{
					RuleID:      "SHELL_SCRIPT_ISSUES",
					RuleName:    "Shell Script Security Issues",
					Description: description,
					Severity:    Medium,
					Category:    MaliciousPattern,
					FilePath:    workflow.Path,
					JobName:     jobName,
					StepName:    step.Name,
					Evidence:    trimmed,
					LineNumber:  lineNumber,
					Remediation: remediation,
				})
			}
		}
	}

	return findings
}

// checkObfuscationDetection detects obfuscated code patterns
// obfuscationPattern is a precompiled obfuscation signature.
//
// Compiled once at package initialisation rather than per step: recompiling
// these inside the job/step loop made regex compilation a dominant cost.
type obfuscationPattern struct {
	re          *regexp.Regexp
	description string
	severity    Severity
}

var obfuscationPatterns = []obfuscationPattern{
	{regexp.MustCompile(`(?i)\$\{[^}]*\[.*\*.*\].*\}`), "Variable expansion with wildcards", High},
	{regexp.MustCompile(`(?i)eval\s*\$\(.*base64.*\)`), "Base64 decoded eval", Critical},
	{regexp.MustCompile(`(?i)\$\(\$\(.*\)\)`), "Nested command substitution", Medium},
	// Non-printable character detection was removed: too many false positives
	// against ordinary GitHub Actions syntax.
	{regexp.MustCompile(`(?i)\\x[0-9a-f]{2}`), "Hex-encoded characters", Medium},
	{regexp.MustCompile(`(?i)\$\{[^}]*#[^}]*\$\{\{[^}]*\}\}[^}]*\}`), "Parameter expansion with user input pattern removal", High},
	{regexp.MustCompile(`(?i)\|\s*xxd\s*-r`), "Hex decode pipeline", High},
	{regexp.MustCompile(`(?i)printf.*\\[0-9]{3}`), "Octal escape sequences", Medium},
}

func checkObfuscationDetection(workflow parser.WorkflowFile) []Finding {
	var findings []Finding
	lineMapper := linenum.NewLineMapper(workflow.Content)

	for jobName, job := range workflow.Workflow.Jobs {
		for stepIdx, step := range job.Steps {
			if step.Run == "" {
				continue
			}

			stepName := step.Name
			if stepName == "" {
				stepName = fmt.Sprintf("Step %d", stepIdx+1)
			}

			for _, obfPattern := range obfuscationPatterns {
				if obfPattern.re.MatchString(step.Run) {
					pattern := linenum.FindPattern{
						Key:   "run",
						Value: step.Run,
					}
					lineResult := lineMapper.FindLineNumber(pattern)
					lineNumber := 0
					if lineResult != nil {
						lineNumber = lineResult.LineNumber
					}

					findings = append(findings, Finding{
						RuleID:      "OBFUSCATION_DETECTION",
						RuleName:    "Code Obfuscation Detection",
						Description: fmt.Sprintf("Detected obfuscation pattern: %s", obfPattern.description),
						Severity:    obfPattern.severity,
						Category:    ShellObfuscation,
						FilePath:    workflow.Path,
						JobName:     jobName,
						StepName:    stepName,
						Evidence:    step.Run,
						Remediation: "Review obfuscated code for malicious intent; use clear, readable commands",
						LineNumber:  lineNumber,
					})
				}
			}
		}
	}

	return findings
}
