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
	"regexp"
	"strconv"
	"strings"

	"github.com/harekrishnarai/flowlyt/v2/pkg/linenum"
	"github.com/harekrishnarai/flowlyt/v2/pkg/parser"
)

// memdumpPatterns are compiled once at package level for efficiency.
var memdumpPatterns = []*regexp.Regexp{
	regexp.MustCompile(`nikitastupin.*memdump\.py`),
	regexp.MustCompile(`(?m)curl[^\n]+\|\s*sudo\s+python3?\s*$`),
	regexp.MustCompile(`/proc/[0-9*/]+/mem`),
	regexp.MustCompile(`ptrace.*PTRACE_PEEKDATA`),
}

// CheckInjectionVulnerabilities is the main entry point for injection vulnerability checks
func CheckInjectionVulnerabilities(workflow parser.WorkflowFile) []Finding {
	findings := make([]Finding, 0, 5)

	findings = append(findings, checkInjectionVulnerabilities(workflow)...)
	findings = append(findings, checkUntrustedCheckoutExecution(workflow)...)
	findings = append(findings, checkGithubEnvUntrustedWrite(workflow)...)
	findings = append(findings, checkMemdumpExfiltration(workflow)...)
	findings = append(findings, checkIndirectPPEBuildTool(workflow)...)

	return findings
}

// checkGithubEnvUntrustedWrite detects untrusted ${{ }} expressions or LD_PRELOAD written to $GITHUB_ENV (EI-001)
func checkGithubEnvUntrustedWrite(workflow parser.WorkflowFile) []Finding {
	var findings []Finding
	lineMapper := linenum.NewLineMapper(workflow.Content)

	ldPreloadRe := regexp.MustCompile(`LD_PRELOAD\s*=`)

	for jobName, job := range workflow.Workflow.Jobs {
		for stepIdx, step := range job.Steps {
			if step.Run == "" {
				continue
			}

			// Check if the step writes to $GITHUB_ENV
			writesToGithubEnv := strings.Contains(step.Run, ">> $GITHUB_ENV") ||
				strings.Contains(step.Run, ">>$GITHUB_ENV") ||
				strings.Contains(step.Run, `>> "$GITHUB_ENV"`)

			if !writesToGithubEnv {
				continue
			}

			// Flag if it also contains an untrusted ${{ }} expression or LD_PRELOAD
			if !strings.Contains(step.Run, "${{") && !ldPreloadRe.MatchString(step.Run) {
				continue
			}

			stepName := step.Name
			if stepName == "" {
				stepName = fmt.Sprintf("Step %d", stepIdx+1)
			}

			// Pinpoint the exact offending line inside the run block (rather than
			// the `run:` block-scalar line) for accurate localization + evidence.
			offending := ""
			for _, raw := range strings.Split(step.Run, "\n") {
				l := strings.TrimSpace(raw)
				writesLine := strings.Contains(l, "$GITHUB_ENV") && strings.Contains(l, ">>")
				if writesLine && (strings.Contains(l, "${{") || ldPreloadRe.MatchString(l)) {
					offending = l
					break
				}
				if writesLine && offending == "" {
					offending = l // fallback: the write itself, if the expression is on another line
				}
			}

			lineNumber := 0
			evidence := step.Run
			if offending != "" {
				if res := lineMapper.FindLineNumber(linenum.FindPattern{Value: offending}); res != nil {
					lineNumber = res.LineNumber
				}
				evidence = offending
			} else if res := lineMapper.FindLineNumber(linenum.FindPattern{Key: "run", Value: step.Run}); res != nil {
				lineNumber = res.LineNumber
			}

			findings = append(findings, Finding{
				RuleID:      "GITHUB_ENV_UNTRUSTED_WRITE",
				RuleName:    "Untrusted Expression Written to GITHUB_ENV",
				Description: "User-controlled data is written directly to $GITHUB_ENV. An attacker can inject arbitrary environment variables including LD_PRELOAD, enabling code execution in all subsequent steps.",
				Severity:    Critical,
				Category:    InjectionAttack,
				FilePath:    workflow.Path,
				JobName:     jobName,
				StepName:    stepName,
				Evidence:    evidence,
				Remediation: "Validate and sanitize all data before writing to $GITHUB_ENV. Never write untrusted ${{ }} expressions directly to $GITHUB_ENV.",
				LineNumber:  lineNumber,
			})
		}
	}

	return findings
}

// checkMemdumpExfiltration detects signatures of the memdump.py technique (CVE-2025-30066) (EI-002)
func checkMemdumpExfiltration(workflow parser.WorkflowFile) []Finding {
	var findings []Finding
	lineMapper := linenum.NewLineMapper(workflow.Content)

	for jobName, job := range workflow.Workflow.Jobs {
		for stepIdx, step := range job.Steps {
			if step.Run == "" {
				continue
			}

			for _, re := range memdumpPatterns {
				if re.MatchString(step.Run) {
					stepName := step.Name
					if stepName == "" {
						stepName = fmt.Sprintf("Step %d", stepIdx+1)
					}

					pat := linenum.FindPattern{Key: "run", Value: step.Run}
					lineResult := lineMapper.FindLineNumber(pat)
					lineNumber := 0
					if lineResult != nil {
						lineNumber = lineResult.LineNumber
					}

					findings = append(findings, Finding{
						RuleID:      "MEMDUMP_EXFILTRATION_SIGNATURE",
						RuleName:    "Process Memory Dump Exfiltration Signature",
						Description: "Workflow contains patterns matching the memdump.py technique used in the March 2025 supply chain attack (CVE-2025-30066) to dump GitHub Actions runner memory and exfiltrate all secrets.",
						Severity:    Critical,
						Category:    MaliciousPattern,
						FilePath:    workflow.Path,
						JobName:     jobName,
						StepName:    stepName,
						Evidence:    step.Run,
						Remediation: "Remove this step immediately. This pattern is associated with known supply chain attacks targeting GitHub Actions secrets.",
						LineNumber:  lineNumber,
					})
					break // one finding per step is enough
				}
			}
		}
	}

	return findings
}

// checkIndirectPPEBuildTool detects Indirect Poisoned Pipeline Execution via build tools (EI-003)
func checkIndirectPPEBuildTool(workflow parser.WorkflowFile) []Finding {
	var findings []Finding
	lineMapper := linenum.NewLineMapper(workflow.Content)

	untrustedHeadRefs := []string{
		"${{ github.event.pull_request.head.sha }}",
		"${{ github.event.pull_request.head.ref }}",
		"${{ github.head_ref }}",
	}

	buildToolPatterns := []string{
		"npm install",
		"npm ci",
		"pip install -e",
		"make ",
		"mvn ",
		"gradle ",
		"yarn install",
		"pnpm install",
		"poetry install",
		"bundle install",
		"cargo build",
	}

	for jobName, job := range workflow.Workflow.Jobs {
		seenUntrustedCheckout := false

		for stepIdx, step := range job.Steps {
			// Check for untrusted-head checkout
			if strings.HasPrefix(step.Uses, "actions/checkout") {
				if step.With != nil {
					if ref, ok := step.With["ref"].(string); ok {
						for _, untrusted := range untrustedHeadRefs {
							if strings.Contains(ref, untrusted) {
								seenUntrustedCheckout = true
								break
							}
						}
					}
				}
				continue
			}

			if !seenUntrustedCheckout || step.Run == "" {
				continue
			}

			// Check if any build tool pattern is present
			for _, tool := range buildToolPatterns {
				match := strings.Contains(step.Run, tool)
				// "make " is a substring of "cmake"; skip cmake invocations.
				if tool == "make " && strings.Contains(step.Run, "cmake") {
					match = false
				}
				if match {
					stepName := step.Name
					if stepName == "" {
						stepName = fmt.Sprintf("Step %d", stepIdx+1)
					}

					pat := linenum.FindPattern{Key: "run", Value: step.Run}
					lineResult := lineMapper.FindLineNumber(pat)
					lineNumber := 0
					if lineResult != nil {
						lineNumber = lineResult.LineNumber
					}

					findings = append(findings, Finding{
						RuleID:      "INDIRECT_PPE_BUILD_TOOL",
						RuleName:    "Indirect Poisoned Pipeline Execution via Build Tool",
						Description: "Workflow checks out untrusted PR code and then runs a build tool that processes attacker-controlled manifests (npm preinstall hooks, setup.py, Makefile targets). An attacker can execute arbitrary code without modifying workflow YAML.",
						Severity:    High,
						Category:    InjectionAttack,
						FilePath:    workflow.Path,
						JobName:     jobName,
						StepName:    stepName,
						Evidence:    tool,
						Remediation: "Use the two-workflow architecture: an unprivileged pull_request workflow builds artifacts only; a privileged workflow_run workflow accesses secrets but never executes untrusted code.",
						LineNumber:  lineNumber,
					})
					break // one finding per step
				}
			}
		}
	}

	return findings
}

// InjectionPatterns contains regex patterns for detecting injection vulnerabilities
type InjectionPatterns struct {
	GitHub []string
	GitLab []string
	Azure  []string
	Tekton []string
}

// GetInjectionPatterns returns patterns for detecting user-controlled input injection
func GetInjectionPatterns() InjectionPatterns {
	return InjectionPatterns{
		GitHub: []string{
			// User-controlled GitHub context variables that can contain malicious input
			`\$\{\{\s*(github\.head_ref|github\.event\.workflow_run\.(head_branch|head_repository\.description|head_repository\.owner\.email|pull_requests[^}]+?(head\.ref|head\.repo\.name)))\s*\}\}`,
			`\$\{\{\s*github\.event\.(issue\.(title|body)|pull_request\.(title|body)|comment\.body|review\.body|review_comment\.body|pages\.[^}]+?\.page_name|head_commit\.message|head_commit\.author\.(email|name)|commits[^}]+?\.author\.(email|name)|pull_request\.head\.(ref|label)|pull_request\.head\.repo\.default_branch|(inputs|client_payload)[^}]+?)\s*\}\}`,
			// Additional untrusted sources: release, discussion, PR head repo, workflow_run commit info
			`\$\{\{\s*github\.event\.(release\.(body|name)|discussion\.(body|title)|pull_request\.head\.repo\.full_name|workflow_run\.head_commit\.(message|author\.(email|name)))\s*\}\}`,
		},
		GitLab: []string{
			// GitLab CI variables with expand_vars that can be dangerous
			`\$\[\[\s*?[^\]]*?(inputs\.[a-zA-Z0-9_-]+)[^\]]*?expand_vars[^\]]*?\s*?\]\]`,
		},
		Azure: []string{
			// Azure DevOps variables that contain user input
			`\$\((Build\.(SourceBranchName|SourceBranch|SourceVersionMessage)|System\.PullRequest\.SourceBranch)\)`,
		},
		Tekton: []string{
			// Tekton Pipeline as Code variables from PR data
			`\{\{\s*(body\.pull_request\.(title|user\.email|body)|source_branch)\s*\}\}`,
		},
	}
}

var injectionPatterns = func() []*regexp.Regexp {
	p := GetInjectionPatterns()
	var compiled []*regexp.Regexp
	for _, group := range [][]string{p.GitHub, p.GitLab, p.Azure, p.Tekton} {
		for _, pattern := range group {
			compiled = append(compiled, regexp.MustCompile(pattern))
		}
	}
	return compiled
}()

func checkInjectionVulnerabilities(workflow parser.WorkflowFile) []Finding {
	var findings []Finding
	lineMapper := linenum.NewLineMapper(workflow.Content)

	// Check each job
	for jobName, job := range workflow.Workflow.Jobs {
		// Check steps
		for stepIdx, step := range job.Steps {
			stepName := step.Name
			if stepName == "" {
				stepName = fmt.Sprintf("Step %d", stepIdx+1)
			}

			// Check 'run' field for shell injection
			if step.Run != "" {
				if hasInjection(step.Run) {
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
						RuleID:      "INJECTION_VULNERABILITY",
						RuleName:    "Code Injection from User Input",
						Description: "The workflow contains injection vulnerability where user-controlled input is directly interpolated into shell commands",
						Severity:    Critical,
						Category:    InjectionAttack,
						FilePath:    workflow.Path,
						JobName:     jobName,
						StepName:    stepName,
						Evidence:    step.Run,
						Remediation: "Use environment variables instead of direct interpolation: assign the value to an environment variable and reference it in the script",
						LineNumber:  lineNumber,
					})
				}
			}

			// Check github-script action for JavaScript injection
			if strings.HasPrefix(step.Uses, "actions/github-script@") {
				if step.With != nil {
					if script, ok := step.With["script"].(string); ok {
						if hasInjection(script) {
							pattern := linenum.FindPattern{
								Key:   "script",
								Value: script,
							}
							lineResult := lineMapper.FindLineNumber(pattern)
							lineNumber := 0
							if lineResult != nil {
								lineNumber = lineResult.LineNumber
							}

							findings = append(findings, Finding{
								RuleID:      "INJECTION_VULNERABILITY",
								RuleName:    "JavaScript Injection in github-script",
								Description: "The github-script action contains injection vulnerability where user-controlled input is directly interpolated into JavaScript code",
								Severity:    Critical,
								Category:    InjectionAttack,
								FilePath:    workflow.Path,
								JobName:     jobName,
								StepName:    stepName,
								Evidence:    script,
								Remediation: "Use context variables and proper escaping instead of direct interpolation in github-script",
								LineNumber:  lineNumber,
							})
						}
					}
				}
			}
		}
	}

	return findings
}

// Interpolation precedes shell validation. A later regex or exit cannot
// make interpolated shell source safe. Plain "$VAR" matches no pattern.
func hasInjection(text string) bool {
	for _, pattern := range injectionPatterns {
		if pattern.MatchString(text) {
			return true
		}
	}
	return false
}

// Walk once per job. A later checkout of the same path replaces the prior
// source; a checkout into a different directory does not.
func checkUntrustedCheckoutExecution(workflow parser.WorkflowFile) []Finding {
	if !hasUntrustedTriggers(workflow) {
		return nil
	}
	var findings []Finding
	mapper := linenum.NewLineMapper(workflow.Content)
	pr := hasPullRequestTrigger(workflow) && !hasPullRequestTargetTrigger(workflow)
	for jobName, job := range workflow.Workflow.Jobs {
		explicit := make(map[string]bool)
		implicit := make(map[string]bool)
		for i, step := range job.Steps {
			if strings.HasPrefix(step.Uses, "actions/checkout@") {
				path, _ := step.With["path"].(string)
				if step.If == "" {
					delete(explicit, path)
					delete(implicit, path)
				}
				if isUntrustedCheckout(step) {
					explicit[path] = true
				} else if ref, _ := step.With["ref"].(string); pr && ref == "" {
					implicit[path] = true
				}
				continue
			}
			if len(explicit)+len(implicit) == 0 {
				continue
			}
			action, _, _ := strings.Cut(step.Uses, "@")
			var severity Severity
			switch {
			case len(explicit) > 0 && (checkoutCommand.MatchString(step.Run) || strings.HasPrefix(action, "./")):
				severity = Critical
			case action == "docker/build-push-action", action == "github/super-linter",
				strings.HasPrefix(action, "reviewdog/action-"), action == "codecov/codecov-action":
				severity = High
			default:
				continue
			}
			name := step.Name
			if name == "" {
				name = "Step " + strconv.Itoa(i+1)
			}
			findings = append(findings, Finding{
				RuleID:      "UNTRUSTED_CHECKOUT_EXECUTION",
				RuleName:    "Code Execution After Untrusted Checkout",
				Description: "The workflow checks out untrusted code and then executes commands that could run malicious code from the checkout",
				Severity:    severity,
				Category:    InjectionAttack,
				FilePath:    workflow.Path,
				JobName:     jobName,
				StepName:    name,
				Evidence:    getStepContent(step),
				Remediation: "Use a trusted checkout reference or run risky commands before checkout",
				LineNumber:  stepLine(mapper, step),
			})
		}
	}
	return findings
}

// hasUntrustedTriggers checks if workflow is triggered by events that can include untrusted code
func hasUntrustedTriggers(workflow parser.WorkflowFile) bool {
	untrustedEvents := []string{
		"pull_request_target",
		"issues",
		"issue_comment",
		"workflow_call",
		eventWorkflowRun,
		triggerPullRequest, // Can be risky in public repos
	}

	if workflow.Workflow.On == nil {
		return false
	}

	// Handle different types of 'on' field
	switch on := workflow.Workflow.On.(type) {
	case string:
		// Single event as string
		for _, event := range untrustedEvents {
			if on == event {
				return true
			}
		}
	case []interface{}:
		// Array of events
		for _, eventInterface := range on {
			if eventStr, ok := eventInterface.(string); ok {
				for _, event := range untrustedEvents {
					if eventStr == event {
						return true
					}
				}
			}
		}
	case map[interface{}]interface{}:
		// Map of events with configuration
		for eventInterface := range on {
			if eventStr, ok := eventInterface.(string); ok {
				for _, event := range untrustedEvents {
					if eventStr == event {
						return true
					}
				}
			}
		}
	case map[string]interface{}:
		// Map of events with configuration (alternative format)
		for eventStr := range on {
			for _, event := range untrustedEvents {
				if eventStr == event {
					return true
				}
			}
		}
	}

	return false
}

var untrustedCheckoutRef = regexp.MustCompile(`(?i)\$\{\{[^}]*\bgithub\.(?:head_ref|event\.(?:pull_request\.head\.(?:ref|sha)|workflow_run\.head_(?:sha|branch)))\b`)

// isUntrustedCheckout determines if a checkout step uses untrusted references
func isUntrustedCheckout(step parser.Step) bool {
	if step.With != nil {
		// Check for explicit untrusted refs
		if ref, ok := step.With["ref"].(string); ok && untrustedCheckoutRef.MatchString(ref) {
			return true
		}

		// Check for repository parameter (might checkout different repo)
		if repo, ok := step.With["repository"].(string); ok {
			if strings.Contains(repo, "${{") && strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(repo, "${{"), "}}")) != "github.repository" {
				return true
			}
		}
	}

	return false
}

var checkoutCommand = regexp.MustCompile(`\b(?:npm\s+(?:run|start|test|ci|install)|yarn\s+(?:run|start|test|install)|pip\s+install|python\s+setup\.py|go\s+(?:run|build|test)|make|mvn|gradle|cargo\s+(?:run|build|test)|bundle\s+(?:exec|install))\b|\./[a-zA-Z0-9_-]+\.(?:sh|py|rb|js)\b|chmod\s+.*\+x`)

func getStepContent(step parser.Step) string {
	if step.Run != "" {
		return step.Run
	}
	if step.Uses != "" {
		return step.Uses
	}
	return "Unknown step content"
}
