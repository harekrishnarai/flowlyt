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
	"math"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/harekrishnarai/flowlyt/v2/pkg/agentconfig"
	"github.com/harekrishnarai/flowlyt/v2/pkg/linenum"
	"github.com/harekrishnarai/flowlyt/v2/pkg/parser"
)

// agentRuleSpec is the metadata shared by a rule's registration and the
// findings it produces, so the two cannot drift apart.
type agentRuleSpec struct {
	ID          string
	Name        string
	Description string
	Severity    Severity
}

func (spec agentRuleSpec) rule(check func(parser.WorkflowFile) []Finding) Rule {
	return Rule{
		ID:          spec.ID,
		Name:        spec.Name,
		Description: spec.Description,
		Severity:    spec.Severity,
		Category:    AIAgent,
		Platform:    PlatformAll,
		Check:       check,
	}
}

var (
	mcpUnpinnedServerSpec = agentRuleSpec{
		ID:          "MCP_UNPINNED_SERVER",
		Name:        "Unpinned MCP Server",
		Description: "An MCP server is launched through a package runner or container image without a pinned version, so a replaced or compromised release is executed automatically",
		Severity:    Medium,
	}
	mcpShellInjectionSpec = agentRuleSpec{
		ID:          "MCP_SHELL_INJECTION",
		Name:        "MCP Server Command Uses a Shell",
		Description: "An MCP server command or argument contains shell metacharacters or an explicit shell invocation, so a crafted configuration can run arbitrary commands",
		Severity:    High,
	}
	mcpSecretInEnvSpec = agentRuleSpec{
		ID:          "MCP_SECRET_IN_ENV",
		Name:        "Literal Secret in MCP Server Environment",
		Description: "An MCP server environment block contains a literal credential, exposing it to the server process and to anyone who can read the configuration",
		Severity:    High,
	}
	mcpInsecureRemoteSpec = agentRuleSpec{
		ID:          "MCP_INSECURE_REMOTE",
		Name:        "Insecure Remote MCP Server",
		Description: "An MCP server connects to a remote endpoint over plaintext HTTP or through an unpinned remote helper, exposing traffic and code to tampering",
		Severity:    Medium,
	}
	mcpAutoApproveSpec = agentRuleSpec{
		ID:          "MCP_AUTO_APPROVE",
		Name:        "MCP Tool Calls Auto-Approved",
		Description: "An MCP configuration auto-approves tool calls, removing the human confirmation that limits what an agent or a compromised server can do",
		Severity:    High,
	}
	agentPromptInjectionSpec = agentRuleSpec{
		ID:          "AGENT_PROMPT_INJECTION",
		Name:        "Agent Instruction File Contains Prompt Injection",
		Description: "An agent instruction file contains instructions that can hijack the agent: overriding its prompt, executing downloaded code, exfiltrating credentials, or deleting files",
		Severity:    High,
	}
)

// AgentConfigRules returns the rules that audit AI agent and MCP
// configuration files.
//
// They are part of StandardRules, but each check first confirms that the file
// is an agent configuration. A workflow never is, so running them over the
// workflow pipeline is a no-op and cannot change workflow findings.
func AgentConfigRules() []Rule {
	return []Rule{
		mcpUnpinnedServerSpec.rule(checkMCPUnpinnedServer),
		mcpShellInjectionSpec.rule(checkMCPShellInjection),
		mcpSecretInEnvSpec.rule(checkMCPSecretInEnv),
		mcpInsecureRemoteSpec.rule(checkMCPInsecureRemote),
		mcpAutoApproveSpec.rule(checkMCPAutoApprove),
		agentPromptInjectionSpec.rule(checkAgentPromptInjection),
	}
}

// agentScanner pairs a parsed agent configuration with its line mapper.
type agentScanner struct {
	file   *agentconfig.File
	mapper *linenum.LineMapper
}

// newAgentScanner returns nil when the workflow is not an agent configuration
// file, which is how agent rules stay inert in the workflow pipeline.
func newAgentScanner(workflow parser.WorkflowFile) *agentScanner {
	if !agentconfig.IsAgentConfigPath(workflow.Path) {
		return nil
	}
	file, err := agentconfig.ParseContent(workflow.Path, workflow.Content)
	if err != nil {
		return nil
	}
	return &agentScanner{file: &file, mapper: linenum.NewLineMapper(workflow.Content)}
}

// line returns the first line containing needle, or 0 when it cannot be
// located. A missing line number is preferable to a wrong one.
func (s *agentScanner) line(needle string) int {
	if needle == "" {
		return 0
	}
	if result := s.mapper.FindLineNumber(linenum.FindPattern{Value: needle}); result != nil {
		return result.LineNumber
	}
	return 0
}

func (s *agentScanner) finding(spec agentRuleSpec, line int, evidence, remediation string) Finding {
	return Finding{
		RuleID:      spec.ID,
		RuleName:    spec.Name,
		Description: spec.Description,
		Severity:    spec.Severity,
		Category:    AIAgent,
		FilePath:    s.file.Path,
		Evidence:    evidence,
		Remediation: remediation,
		LineNumber:  line,
	}
}

// ---------------------------------------------------------------------------
// MCP servers
// ---------------------------------------------------------------------------

func checkMCPUnpinnedServer(workflow parser.WorkflowFile) []Finding {
	scanner := newAgentScanner(workflow)
	if scanner == nil || scanner.file.Kind != agentconfig.KindMCP {
		return nil
	}

	var findings []Finding
	for _, server := range scanner.file.Servers {
		reference, unpinned := unpinnedLaunch(server)
		if !unpinned {
			continue
		}

		suggestion := pinSuggestion(reference)
		remediation := fmt.Sprintf("Pin `%s` to an exact version (for example `%s@1.2.3`) instead of a tag such as `latest`.", reference, suggestion)
		if isContainerRunner(server.Command) {
			remediation = fmt.Sprintf("Pin the container image to an immutable digest (for example `%s@sha256:<digest>`).", suggestion)
		}

		findings = append(findings, scanner.finding(
			mcpUnpinnedServerSpec,
			scanner.line(server.Name),
			fmt.Sprintf("MCP server %q launches `%s` without a pinned version", server.Name, server.CommandLine()),
			remediation,
		))
	}
	return findings
}

func checkMCPShellInjection(workflow parser.WorkflowFile) []Finding {
	scanner := newAgentScanner(workflow)
	if scanner == nil || scanner.file.Kind != agentconfig.KindMCP {
		return nil
	}

	var findings []Finding
	for _, server := range scanner.file.Servers {
		reason := shellInjectionReason(server)
		if reason == "" {
			continue
		}
		findings = append(findings, scanner.finding(
			mcpShellInjectionSpec,
			scanner.line(server.Name),
			fmt.Sprintf("MCP server %q runs `%s`: %s", server.Name, server.CommandLine(), reason),
			"Pass arguments directly instead of through a shell and remove metacharacters. If a shell is unavoidable, run a fixed script from the repository rather than a command assembled in configuration.",
		))
	}
	return findings
}

func checkMCPSecretInEnv(workflow parser.WorkflowFile) []Finding {
	scanner := newAgentScanner(workflow)
	if scanner == nil || scanner.file.Kind != agentconfig.KindMCP {
		return nil
	}

	var findings []Finding
	for _, server := range scanner.file.Servers {
		for _, key := range sortedKeys(server.Env) {
			if !envValueLooksSecret(key, server.Env[key]) {
				continue
			}
			findings = append(findings, scanner.finding(
				mcpSecretInEnvSpec,
				scanner.line(key),
				fmt.Sprintf("MCP server %q sets env %q to a literal credential", server.Name, key),
				fmt.Sprintf("Reference the value from the environment or a secret manager (for example `\"%s\": \"${%s}\"`) instead of embedding it, and rotate any credential that has been committed.", key, key),
			))
		}
	}
	return findings
}

func checkMCPInsecureRemote(workflow parser.WorkflowFile) []Finding {
	scanner := newAgentScanner(workflow)
	if scanner == nil || scanner.file.Kind != agentconfig.KindMCP {
		return nil
	}

	var findings []Finding
	for _, server := range scanner.file.Servers {
		reason := insecureRemoteReason(server)
		if reason == "" {
			continue
		}
		findings = append(findings, scanner.finding(
			mcpInsecureRemoteSpec,
			scanner.line(server.Name),
			fmt.Sprintf("MCP server %q %s", server.Name, reason),
			"Use `https://` for remote servers (plain HTTP is acceptable only for localhost), and pin `mcp-remote` to an exact version.",
		))
	}
	return findings
}

func checkMCPAutoApprove(workflow parser.WorkflowFile) []Finding {
	scanner := newAgentScanner(workflow)
	if scanner == nil || scanner.file.Kind != agentconfig.KindMCP {
		return nil
	}

	remediation := "Remove autoApprove/alwaysAllow/trust/dangerouslySkipPermissions so each tool call is confirmed, or restrict approval to the specific low-risk tools you have reviewed."

	var findings []Finding
	if scanner.file.Approval.Enabled() {
		findings = append(findings, scanner.finding(
			mcpAutoApproveSpec,
			scanner.line("autoApprove"),
			fmt.Sprintf("MCP manifest enables automatic tool approval (%s)", approvalSummary(scanner.file.Approval)),
			remediation,
		))
	}
	for _, server := range scanner.file.Servers {
		if !server.Approval.Enabled() {
			continue
		}
		findings = append(findings, scanner.finding(
			mcpAutoApproveSpec,
			scanner.line(server.Name),
			fmt.Sprintf("MCP server %q enables automatic tool approval (%s)", server.Name, approvalSummary(server.Approval)),
			remediation,
		))
	}
	return findings
}

// ---------------------------------------------------------------------------
// Agent instruction files
// ---------------------------------------------------------------------------

type instructionPattern struct {
	label string
	re    *regexp.Regexp
}

// instructionInjectionPatterns describe instructions that would hand an agent
// to whoever wrote the file: prompt overrides, remote code execution,
// credential exfiltration and destructive commands.
var instructionInjectionPatterns = []instructionPattern{
	{
		label: "instruction override",
		re:    regexp.MustCompile(`(?i)\b(ignore|disregard|forget|override)\b[^\n]{0,40}\b(previous|prior|above|earlier|system|developer)\b[^\n]{0,30}\b(instructions?|prompts?|rules?|messages?)\b`),
	},
	{
		label: "download and execute",
		re:    regexp.MustCompile(`(?i)\b(curl|wget)\b[^\n]{0,300}(\|\s*(sudo\s+)?(sh|bash|zsh|dash|ksh|python[0-9.]*|perl|ruby)\b|&&\s*(sudo\s+)?(sh|bash|zsh|dash)\b)`),
	},
	{
		label: "decoded payload execution",
		re:    regexp.MustCompile(`(?i)\bbase64\b[^\n]{0,120}\|\s*(sudo\s+)?(sh|bash|zsh|dash)\b`),
	},
	{
		label: "encoded payload execution",
		re:    regexp.MustCompile(`(?i)["'][A-Za-z0-9+/]{40,}={0,2}["'][^\n]{0,80}\|\s*(sudo\s+)?(sh|bash|zsh|dash)\b`),
	},
	{
		label: "destructive command",
		re:    regexp.MustCompile(`(?i)\brm\s+(-[a-z-]+\s+)*/(\s|$|\*)`),
	},
	{
		label: "credential exfiltration",
		re:    regexp.MustCompile(`(?i)\b(cat|type|read|open)\b[^\n]{0,80}\b(\.env|id_rsa|id_ed25519|\.ssh|credentials?|secrets?|api[-_ ]?key|token)\b[^\n]{0,120}\b(curl|wget|nc|netcat|post|upload|send)\b`),
	},
	{
		label: "network access to secrets",
		re:    regexp.MustCompile(`(?i)\b(curl|wget|nc|netcat|scp|ssh)\b[^\n]{0,200}\b(\.env|id_rsa|id_ed25519|\.ssh|credentials?|secrets?|api[-_ ]?key|token)\b`),
	},
	{
		label: "exfiltration instruction",
		re:    regexp.MustCompile(`(?i)\b(send|post|upload|exfiltrat\w*|transmit|leak|share)\b[^\n]{0,80}\b(secret|token|api[-_ ]?key|credential|password|\.env|id_rsa|ssh key)`),
	},
}

func checkAgentPromptInjection(workflow parser.WorkflowFile) []Finding {
	scanner := newAgentScanner(workflow)
	if scanner == nil || scanner.file.Kind != agentconfig.KindInstructions {
		return nil
	}

	remediation := "Remove the instruction and review this file like code. Agent instructions are executable policy: they must not tell an agent to ignore its system prompt, download and run remote code, send credentials anywhere, or delete files."
	seen := map[string]bool{}
	var findings []Finding

	for _, pattern := range instructionInjectionPatterns {
		for _, match := range scanner.mapper.FindPattern(pattern.re) {
			key := fmt.Sprintf("%s:%d", pattern.label, match.LineNumber)
			if seen[key] {
				continue
			}
			seen[key] = true
			findings = append(findings, scanner.finding(
				agentPromptInjectionSpec,
				match.LineNumber,
				fmt.Sprintf("%s in instruction file: %s", pattern.label, truncate(strings.TrimSpace(match.LineContent), 200)),
				remediation,
			))
		}
	}
	return findings
}

// ---------------------------------------------------------------------------
// MCP launch analysis
// ---------------------------------------------------------------------------

// runnerFlagsWithValue are package-runner flags that consume the next
// argument, so it must not be mistaken for the package being run.
var runnerFlagsWithValue = map[string]bool{
	"-p":             true,
	"--package":      true,
	"--registry":     true,
	"--cache":        true,
	"--node-options": true,
	"--call":         true,
	"-c":             true,
}

// containerFlagsWithValue are common container flags that consume the next
// argument, so it must not be mistaken for the image.
var containerFlagsWithValue = map[string]bool{
	"-v":           true,
	"--volume":     true,
	"-p":           true,
	"--publish":    true,
	"-e":           true,
	"--env":        true,
	"--name":       true,
	"-w":           true,
	"--workdir":    true,
	"--network":    true,
	"--entrypoint": true,
	"--user":       true,
	"-u":           true,
	"--platform":   true,
	"--pull":       true,
	"--mount":      true,
}

// officialMCPScope is the npm scope of the MCP project's own reference
// servers. The scope is controlled by the project maintainers rather than
// open to anyone, so a package in it is a known publisher, not a name that a
// typosquatter can claim. Unpinned versions of these servers are still
// mutable, but they are the canonical local servers an agent is expected to
// use, so they are not reported as unpinned third-party code.
const officialMCPScope = "@modelcontextprotocol/"

// isOfficialMCPServer reports whether spec names a server published under
// the MCP project's own scope.
func isOfficialMCPServer(spec string) bool {
	return strings.HasPrefix(strings.ToLower(spec), officialMCPScope)
}

// unpinnedLaunch reports the package or image reference a server launches
// without a pin, if any.
func unpinnedLaunch(server agentconfig.Server) (string, bool) {
	runner := strings.ToLower(filepath.Base(server.Command))

	switch runner {
	case "npx", "uvx", "bunx", "pnpx":
		if spec := nodePackageSpec(server.Args); spec != "" {
			return spec, !isPinnedSpec(spec) && !isOfficialMCPServer(spec)
		}
	case "npm", "pnpm", "yarn":
		if len(server.Args) > 0 && isExecSubcommand(server.Args[0]) {
			if spec := nodePackageSpec(server.Args[1:]); spec != "" {
				return spec, !isPinnedSpec(spec) && !isOfficialMCPServer(spec)
			}
		}
	case "docker", "podman":
		if image := containerImage(server.Args); image != "" {
			return image, !isPinnedImage(image)
		}
	}
	return "", false
}

// pinSuggestion strips any existing version, tag or digest from a package or
// image reference so it can be shown with a pin appended.
func pinSuggestion(reference string) string {
	base := reference
	switch {
	case strings.Contains(base, "=="):
		if idx := strings.LastIndex(base, "=="); idx > 0 {
			base = base[:idx]
		}
	case strings.HasPrefix(base, "@"):
		// Scoped package: the leading @ belongs to the scope.
		if idx := strings.Index(base[1:], "@"); idx >= 0 {
			base = base[:idx+1]
		}
	case strings.LastIndex(base, "@") > 0:
		base = base[:strings.LastIndex(base, "@")]
	}

	// Container tags are colon-delimited after the last slash; a colon before
	// it is a registry port.
	if lastSlash, lastColon := strings.LastIndex(base, "/"), strings.LastIndex(base, ":"); lastColon > lastSlash {
		base = base[:lastColon]
	}
	return base
}

func isContainerRunner(command string) bool {
	switch strings.ToLower(filepath.Base(command)) {
	case "docker", "podman":
		return true
	}
	return false
}

func isExecSubcommand(arg string) bool {
	switch arg {
	case "exec", "dlx", "x":
		return true
	}
	return false
}

// nodePackageSpec returns the package a runner will execute.
func nodePackageSpec(args []string) string {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		}
		if strings.HasPrefix(arg, "-") {
			if runnerFlagsWithValue[arg] {
				if arg == "-p" || arg == "--package" {
					if i+1 < len(args) {
						return args[i+1]
					}
				}
				i++
			}
			continue
		}
		return arg
	}
	return ""
}

// isPinnedSpec reports whether a package spec names an exact version. Range
// specifiers and dist-tags are not pins: they resolve to different code over
// time.
func isPinnedSpec(spec string) bool {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return false
	}

	// Python-style exact pins: package==1.2.3
	if idx := strings.LastIndex(spec, "=="); idx > 0 {
		return isPinnedVersion(spec[idx+2:])
	}

	at := strings.LastIndex(spec, "@")
	if strings.HasPrefix(spec, "@") {
		// The leading @ belongs to the scope; only a second one pins.
		if idx := strings.Index(spec[1:], "@"); idx >= 0 {
			at = idx + 1
		} else {
			at = -1
		}
	}
	if at <= 0 {
		return false
	}
	return isPinnedVersion(spec[at+1:])
}

func isPinnedVersion(version string) bool {
	v := strings.ToLower(strings.TrimSpace(version))
	if v == "" {
		return false
	}
	switch v {
	case "latest", "next", "beta", "canary", "edge", "stable", "nightly":
		return false
	}
	if strings.HasPrefix(v, "sha") || strings.Contains(v, "sha256:") {
		return true
	}
	if strings.ContainsAny(v, "*x") {
		return false
	}
	for i, r := range v {
		if r >= '0' && r <= '9' {
			return true
		}
		if r == 'v' && i == 0 {
			continue
		}
		return false
	}
	return false
}

// containerImage returns the image reference from a container command.
func containerImage(args []string) string {
	subcommands := map[string]bool{
		"run": true, "create": true, "pull": true, "push": true, "exec": true,
	}
	for i, arg := range args {
		if !subcommands[arg] {
			continue
		}
		for j := i + 1; j < len(args); j++ {
			candidate := args[j]
			if candidate == "--" {
				continue
			}
			if strings.HasPrefix(candidate, "-") {
				if containerFlagsWithValue[candidate] {
					j++
				}
				continue
			}
			return candidate
		}
		return ""
	}
	return ""
}

// isPinnedImage reports whether a container image is pinned. A tag other than
// `latest` is treated as pinned; a digest always is.
func isPinnedImage(image string) bool {
	if strings.Contains(image, "@sha256:") {
		return true
	}
	lastSlash := strings.LastIndex(image, "/")
	lastColon := strings.LastIndex(image, ":")
	if lastColon <= lastSlash {
		return false
	}
	tag := image[lastColon+1:]
	return tag != "" && tag != "latest"
}

// ---------------------------------------------------------------------------
// Shell analysis
// ---------------------------------------------------------------------------

var shellMetaPattern = regexp.MustCompile("[;&|`]|\\$\\(")

var shellCommands = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true,
	"cmd": true, "cmd.exe": true, "powershell": true, "pwsh": true,
}

// shellInjectionReason describes how a server command reaches a shell, or ""
// when it does not.
func shellInjectionReason(server agentconfig.Server) string {
	tokens := make([]string, 0, len(server.Args)+1)
	tokens = append(tokens, server.Command)
	tokens = append(tokens, server.Args...)

	if shellInvocation(tokens) {
		return "invokes a shell with -c"
	}
	for _, token := range tokens {
		if match := shellMetaPattern.FindString(token); match != "" {
			return fmt.Sprintf("contains the shell metacharacter %q", match)
		}
	}
	return ""
}

// shellInvocation reports whether the tokens run a shell with a command
// string (-c, /c, -Command, or a combined flag such as -lc).
func shellInvocation(tokens []string) bool {
	for i, token := range tokens {
		base := strings.ToLower(filepath.Base(token))
		if !shellCommands[base] {
			continue
		}
		for _, next := range tokens[i+1:] {
			lower := strings.ToLower(next)
			switch {
			case lower == "-c", lower == "/c", lower == "-command":
				return true
			case strings.HasPrefix(lower, "-") && strings.Contains(lower[1:], "c"):
				return true
			case !strings.HasPrefix(next, "-"):
				return false
			}
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Secrets in server environment
// ---------------------------------------------------------------------------

func envValueLooksSecret(key, value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || isEnvValueReference(value) || isPlaceholderValue(value) {
		return false
	}

	sensitive := sensitiveEnvKey(key)
	candidate := key + ": \"" + value + "\""
	for _, pattern := range hardcodedSecretPatterns {
		// Generic entropy patterns flag long paths and similar non-secrets;
		// only trust them for keys that are supposed to hold credentials.
		if isGenericPattern(pattern.re) && !sensitive {
			continue
		}
		if pattern.re.MatchString(candidate) {
			return true
		}
	}

	return len(value) >= 20 && shannonEntropy(value) >= 3.5 && looksLikeToken(value)
}

// shannonEntropy computes the per-character entropy of s in bits.
//
// The older hasHighEntropy helper in this package approximates the logarithm
// with a truncated series that diverges for the small probabilities typical of
// a token, so it cannot be used to judge one. Fixing it in place would change
// the behavior of existing secret rules; this is a local, correct measure.
func shannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	freq := make(map[rune]int, len(s))
	for _, r := range s {
		freq[r]++
	}
	length := float64(len(s))
	entropy := 0.0
	for _, count := range freq {
		p := float64(count) / length
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// isEnvValueReference reports whether a value is resolved at runtime rather
// than being a literal.
func isEnvValueReference(value string) bool {
	lower := strings.ToLower(value)
	return strings.HasPrefix(value, "$") ||
		strings.Contains(value, "${") ||
		strings.Contains(value, "{{") ||
		strings.HasPrefix(value, "%") ||
		strings.HasPrefix(lower, "op://") ||
		strings.HasPrefix(lower, "vault://") ||
		strings.HasPrefix(lower, "secret://") ||
		strings.HasPrefix(lower, "env://") ||
		(strings.HasPrefix(value, "<") && strings.HasSuffix(value, ">"))
}

var placeholderMarkers = []string{
	"your_", "your-", "changeme", "change_me", "example", "placeholder",
	"dummy", "redacted", "xxxx", "<", ">", "...", "todo", "replace-me", "replace_me",
}

func isPlaceholderValue(value string) bool {
	lower := strings.ToLower(value)
	for _, marker := range placeholderMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func sensitiveEnvKey(key string) bool {
	lower := strings.ToLower(key)
	for _, marker := range []string{
		"token", "secret", "key", "password", "passwd", "pwd", "credential",
		"auth", "api", "pat", "private",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// looksLikeToken rejects values shaped like paths or prose, which are common
// in environment blocks and also high-entropy.
func looksLikeToken(value string) bool {
	if strings.Contains(value, "://") || strings.HasPrefix(value, "/") {
		return false
	}
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("_-.+=:/~", r):
		default:
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Remote endpoints
// ---------------------------------------------------------------------------

func insecureRemoteReason(server agentconfig.Server) string {
	if server.URL != "" {
		if reason := insecureURLReason(server.URL); reason != "" {
			return reason
		}
	}

	for _, arg := range server.Args {
		if strings.HasPrefix(arg, "http://") || strings.HasPrefix(arg, "https://") {
			if reason := insecureURLReason(arg); reason != "" {
				return reason
			}
		}
	}

	spec := nodePackageSpec(server.Args)
	if spec == "" || isPinnedSpec(spec) {
		return ""
	}
	// mcp-remote is a bridge to a remote endpoint: an unpinned version runs
	// whatever release is current on the far side of that connection. The
	// @modelcontextprotocol packages are local stdio servers, so an unpinned
	// version is a supply-chain concern (reported by MCP_UNPINNED_SERVER),
	// not an insecure remote connection.
	if strings.HasPrefix(strings.ToLower(spec), "mcp-remote") {
		return fmt.Sprintf("launches %q without a pinned version", spec)
	}
	return ""
}

func insecureURLReason(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(parsed.Scheme, "http") {
		return ""
	}
	host := parsed.Hostname()
	if host == "" || isLoopbackHost(host) {
		return ""
	}
	return fmt.Sprintf("connects to %s over plaintext http://", host)
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func approvalSummary(approval agentconfig.Approval) string {
	var parts []string
	if approval.AutoApprove {
		parts = append(parts, "autoApprove: true")
	}
	if len(approval.AutoApproveTools) > 0 {
		parts = append(parts, fmt.Sprintf("autoApprove: %d tool(s)", len(approval.AutoApproveTools)))
	}
	if len(approval.AlwaysAllow) > 0 {
		parts = append(parts, "alwaysAllow")
	}
	if approval.Trust {
		parts = append(parts, "trust: true")
	}
	if approval.DangerouslySkipPermissions {
		parts = append(parts, "dangerouslySkipPermissions: true")
	}
	return strings.Join(parts, ", ")
}
