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
	"regexp"
	"strings"

	"github.com/harekrishnarai/flowlyt/v2/pkg/linenum"
	"github.com/harekrishnarai/flowlyt/v2/pkg/parser"
)

// CheckShellInjectionVulnerabilities is the main entry point for shell injection checks
func CheckShellInjectionVulnerabilities(workflow parser.WorkflowFile) []Finding {
	findings := make([]Finding, 0, 3)

	findings = append(findings, checkShellInjectionVulnerabilities(workflow)...)
	findings = append(findings, checkSelfHostedRunnerSecurity(workflow)...)
	findings = append(findings, checkScriptInjectionVulnerabilities(workflow)...)

	return findings
}

// checkShellInjectionVulnerabilities detects shell injection vulnerabilities in scripts
func checkShellInjectionVulnerabilities(workflow parser.WorkflowFile) []Finding {
	var findings []Finding
	lineMapper := linenum.NewLineMapper(workflow.Content)

	// More specific patterns for shell injection detection that avoid common false positives
	shellInjectionPatterns := []string{
		// Eval with direct user input (high risk)
		`eval.*\$\{\{\s*(github\.event\.(issue\.(title|body)|pull_request\.(title|body)|comment\.body)|github\.head_ref)`,
		// Direct command execution with user-controlled input
		`(bash|sh|zsh)\s+-c\s+["'].*\$\{\{\s*(github\.event\.(issue|pull_request|comment)|github\.head_ref)`,
		// Dangerous piping of user input to shell
		`echo.*\$\{\{\s*(github\.event\.(issue|pull_request|comment)|github\.head_ref).*\|\s*(bash|sh|zsh)`,
	}

	// Less specific patterns that might have legitimate use but still worth flagging
	potentialPatterns := []string{
		// Command substitution with any user input (medium risk)
		`\$\([^)]*\$\{\{\s*github\.event\.[^}]*\}\}[^)]*\)`,
	}

	// Compile patterns
	var compiledHighRiskPatterns []*regexp.Regexp
	var compiledMediumRiskPatterns []*regexp.Regexp

	for _, pattern := range shellInjectionPatterns {
		if compiled, err := regexp.Compile(pattern); err == nil {
			compiledHighRiskPatterns = append(compiledHighRiskPatterns, compiled)
		}
	}

	for _, pattern := range potentialPatterns {
		if compiled, err := regexp.Compile(pattern); err == nil {
			compiledMediumRiskPatterns = append(compiledMediumRiskPatterns, compiled)
		}
	}

	// Check each job
	for jobName, job := range workflow.Workflow.Jobs {
		for stepIdx, step := range job.Steps {
			stepName := step.Name
			if stepName == "" {
				stepName = "Step " + string(rune('1'+stepIdx))
			}

			if step.Run != "" {
				// Check high-risk patterns first
				for _, pattern := range compiledHighRiskPatterns {
					if pattern.MatchString(step.Run) {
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
							RuleID:      "SHELL_INJECTION",
							RuleName:    "Shell Injection Vulnerability",
							Description: "The script contains shell injection vulnerability where user input is executed directly in shell context",
							Severity:    Critical,
							Category:    InjectionAttack,
							FilePath:    workflow.Path,
							JobName:     jobName,
							StepName:    stepName,
							Evidence:    step.Run,
							Remediation: "Sanitize user input or use environment variables instead of direct interpolation in shell commands",
							LineNumber:  lineNumber,
						})
					}
				}

				// Check medium-risk patterns
				for _, pattern := range compiledMediumRiskPatterns {
					if pattern.MatchString(step.Run) {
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
							RuleID:      "SHELL_INJECTION",
							RuleName:    "Shell Injection Vulnerability",
							Description: "The script contains potential shell injection where GitHub Actions expressions are used in command substitution",
							Severity:    High,
							Category:    InjectionAttack,
							FilePath:    workflow.Path,
							JobName:     jobName,
							StepName:    stepName,
							Evidence:    step.Run,
							Remediation: "Use environment variables or validate input before using in command substitution",
							LineNumber:  lineNumber,
						})
					}
				}

				// Check for dangerous command patterns
				dangerousCommands := []string{
					`curl.*\|.*bash`,
					`wget.*\|.*sh`,
					`echo.*\|.*sh`,
					`printf.*\|.*bash`,
				}

				for _, cmdPattern := range dangerousCommands {
					if matched, _ := regexp.MatchString(cmdPattern, step.Run); matched {
						// Check if it contains user input
						if strings.Contains(step.Run, "${{") {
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
								RuleID:      "SHELL_INJECTION",
								RuleName:    "Dangerous Shell Command with User Input",
								Description: "The script executes potentially dangerous shell commands with user-controlled input",
								Severity:    High,
								Category:    InjectionAttack,
								FilePath:    workflow.Path,
								JobName:     jobName,
								StepName:    stepName,
								Evidence:    step.Run,
								Remediation: "Avoid piping user input directly to shell interpreters; validate and sanitize input first",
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

func runnerExposure(on any) Severity {
	severity := Low
	for _, event := range extractTriggerNames(on) {
		switch event {
		case triggerPullRequest, "pull_request_target", "pull_request_review", "pull_request_review_comment":
			return Critical
		case "issues", "issue_comment", "repository_dispatch", eventWorkflowRun, "discussion", "discussion_comment", "public", "gollum":
			severity = Medium
		}
	}
	return severity
}

func checkSelfHostedRunnerSecurity(workflow parser.WorkflowFile) []Finding {
	severity := runnerExposure(workflow.Workflow.On)
	if severity == Low {
		return nil
	}
	return runnerFindings(workflow, severity)
}

func checkSelfHostedPolicy(workflow parser.WorkflowFile) []Finding {
	if runnerExposure(workflow.Workflow.On) != Low {
		return nil
	}
	return runnerFindings(workflow, Low)
}

func runnerFindings(workflow parser.WorkflowFile, exposure Severity) []Finding {
	var findings []Finding
	var mapper *linenum.LineMapper
	for name, job := range workflow.Workflow.Jobs {
		kind := classifyRunner(job.RunsOn, job.Strategy["matrix"])
		if kind == runnerManaged || (exposure == Low && kind != runnerSelfHosted) {
			continue
		}
		f := Finding{
			RuleID:      "SELF_HOSTED_RUNNER_SECURITY",
			RuleName:    "Self-Hosted Runner Security Risk",
			Description: "An externally triggered job can select a self-hosted runner and execute code on your infrastructure",
			Severity:    exposure,
			Category:    AccessControl,
			FilePath:    workflow.Path,
			JobName:     name,
			Evidence:    getRunsOnValue(job),
			Remediation: "Restrict self-hosted runners to trusted events or use GitHub-hosted runners",
		}
		switch {
		case exposure == Low:
			f.RuleID = "SELF_HOSTED_RUNNER_POLICY"
			f.RuleName = "Self-Hosted Runner Policy"
			f.Description = "This job can select a self-hosted runner"
			f.Remediation = "Review runner access and isolate jobs on clean, ephemeral runners"
		case kind == runnerUnknown:
			f.Severity = Medium
			f.Description = "An externally triggered job selects an unverified runner that may be self-hosted"
			f.Remediation = "Verify the runner group and restrict dynamic runner selection to approved labels"
		case exposure == Critical:
			f.Description = "Pull requests can trigger a job that selects a self-hosted runner, risking code execution on your infrastructure"
		}
		if mapper == nil {
			mapper = linenum.NewLineMapper(workflow.Content)
		}
		if line := mapper.FindLineNumber(linenum.FindPattern{Key: "runs-on", Value: f.Evidence}); line != nil {
			f.LineNumber = line.LineNumber
		}
		findings = append(findings, f)
	}
	return findings
}

// checkScriptInjectionVulnerabilities detects inline script injection vulnerabilities
func checkScriptInjectionVulnerabilities(workflow parser.WorkflowFile) []Finding {
	var findings []Finding
	lineMapper := linenum.NewLineMapper(workflow.Content)

	// Check each job
	for jobName, job := range workflow.Workflow.Jobs {
		for stepIdx, step := range job.Steps {
			stepName := step.Name
			if stepName == "" {
				stepName = "Step " + string(rune('1'+stepIdx))
			}

			// Check for dangerous script injection in github-script action
			if strings.HasPrefix(step.Uses, "actions/github-script@") && step.With != nil {
				if script, ok := step.With["script"].(string); ok {
					// Look for dangerous patterns in JavaScript
					dangerousPatterns := []string{
						// Direct eval with user input
						`eval\s*\(\s*.*\$\{\{[^}]*\}\}.*\)`,
						// Function constructor with user input
						`new\s+Function\s*\(\s*.*\$\{\{[^}]*\}\}.*\)`,
						// Dynamic require/import with user input
						`require\s*\(\s*.*\$\{\{[^}]*\}\}.*\)`,
						`import\s*\(\s*.*\$\{\{[^}]*\}\}.*\)`,
						// Process execution with user input
						`exec\s*\(\s*.*\$\{\{[^}]*\}\}.*\)`,
						`spawn\s*\(\s*.*\$\{\{[^}]*\}\}.*\)`,
					}

					for _, pattern := range dangerousPatterns {
						if matched, _ := regexp.MatchString(pattern, script); matched {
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
								RuleID:      "SCRIPT_INJECTION",
								RuleName:    "Script Injection Vulnerability",
								Description: "The github-script action contains dangerous patterns that could lead to script injection",
								Severity:    Critical,
								Category:    InjectionAttack,
								FilePath:    workflow.Path,
								JobName:     jobName,
								StepName:    stepName,
								Evidence:    script,
								Remediation: "Avoid using eval, Function constructor, or dynamic imports with user input; use safe alternatives",
								LineNumber:  lineNumber,
							})
							break
						}
					}
				}
			}

			// Check for PowerShell injection in Windows runners
			if step.Shell == "powershell" || step.Shell == "pwsh" {
				if step.Run != "" && strings.Contains(step.Run, "${{") {
					// PowerShell injection patterns
					powershellPatterns := []string{
						`Invoke-Expression.*\$\{\{[^}]*\}\}`,
						`Invoke-Command.*\$\{\{[^}]*\}\}`,
						`&\s*\$\{\{[^}]*\}\}`,
						`\.\s*\$\{\{[^}]*\}\}`,
					}

					for _, pattern := range powershellPatterns {
						if matched, _ := regexp.MatchString(pattern, step.Run); matched {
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
								RuleID:      "SCRIPT_INJECTION",
								RuleName:    "PowerShell Injection Vulnerability",
								Description: "The PowerShell script contains injection vulnerability with user-controlled input",
								Severity:    Critical,
								Category:    InjectionAttack,
								FilePath:    workflow.Path,
								JobName:     jobName,
								StepName:    stepName,
								Evidence:    step.Run,
								Remediation: "Use PowerShell parameters or environment variables instead of direct string interpolation",
								LineNumber:  lineNumber,
							})
							break
						}
					}
				}
			}
		}
	}

	return findings
}
