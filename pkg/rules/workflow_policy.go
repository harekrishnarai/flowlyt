package rules

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/harekrishnarai/flowlyt/v2/pkg/parser"
)

func checkUnsafeCheckout(workflow parser.WorkflowFile) []Finding {
	var findings []Finding
	for name, job := range workflow.Workflow.Jobs {
		for _, step := range job.Steps {
			value, ok := step.With["allow-unsafe-pr-checkout"]
			if !ok || !isCheckoutAction(step.Uses) || literalInput(value) != "true" {
				continue
			}
			findings = append(findings, Finding{
				RuleID: "UNSAFE_PR_CHECKOUT", RuleName: "Unsafe PR Checkout Allowed",
				Category: SupplyChain, Severity: Medium,
				FilePath: workflow.Path, JobName: name, StepName: step.Name, LineNumber: step.UsesLine,
				Evidence:    "allow-unsafe-pr-checkout: true",
				Description: "The checkout step opts out of fork checkout protection on privileged triggers. This setting alone does not prove fork code ran.",
				Remediation: "Remove allow-unsafe-pr-checkout. Build untrusted code in a separate, unprivileged pull_request job.",
			})
		}
	}
	return findings
}

func isLiteralFalse(value any) bool {
	return literalInput(value) == "false"
}

func checkCheckoutPersistence(workflow parser.WorkflowFile) []Finding {
	var findings []Finding
	for name, job := range workflow.Workflow.Jobs {
		if isLiteralFalse(job.If) {
			continue
		}
		permissions := job.Permissions
		if permissions == nil {
			permissions = workflow.Workflow.Permissions
		}
		upload, _ := checkoutUploads(job)
		for i, step := range job.Steps {
			// The artifact rule covers checkouts followed by an upload.
			if i < upload || !isCheckoutAction(step.Uses) || step.WithExpression != "" || isLiteralFalse(step.If) {
				continue
			}
			v, explicit := step.With["persist-credentials"]
			if explicit && literalInput(v) != "true" {
				continue
			}
			severity := Low
			description := "Checkout keeps Git credentials available to later steps until post-job cleanup. This is not evidence of a credential leak."
			if i == len(job.Steps)-1 {
				severity = Info
				description = "The final checkout keeps Git credentials until post-job cleanup. No later step is configured to use them."
			} else if !explicit && permissions != nil && !permissionGrantsWrite(permissions, "contents") &&
				step.With["token"] == nil && step.With["ssh-key"] == nil {
				continue
			}
			findings = append(findings, Finding{
				RuleID: "CHECKOUT_CREDENTIALS_PERSISTED", RuleName: "Checkout Credentials Persisted",
				Category: SecretExposure, Severity: severity,
				FilePath: workflow.Path, JobName: name, StepName: step.Name, LineNumber: step.UsesLine,
				Evidence:    step.Uses,
				Description: description,
				Remediation: "Set persist-credentials: false unless subsequent Git commands need authentication.",
			})
		}
	}
	return findings
}

func checkDebugConfiguration(workflow parser.WorkflowFile) []Finding {
	var findings []Finding
	check := func(env map[string]string, path, job, step string) {
		for key, value := range env {
			if (key != "ACTIONS_STEP_DEBUG" && key != "ACTIONS_RUNNER_DEBUG") || literalInput(value) != "true" {
				continue
			}
			findings = append(findings, Finding{
				RuleID: "DEBUG_CONFIGURATION", RuleName: "Debug Flag in Workflow Environment",
				Category: DataExposure, Severity: Low,
				FilePath: workflow.Path, JobName: job, StepName: step, YAMLPath: path + "." + key,
				Evidence:    key + ": " + value,
				Description: "A debug flag is set in env. Runner diagnostics also depend on GitHub settings and rerun options; this declaration does not prove logging is active.",
				Remediation: "Remove persistent debug flags and review Actions secrets, variables and rerun settings.",
			})
		}
	}
	check(workflow.Workflow.Env, "env", "", "")
	for name, job := range workflow.Workflow.Jobs {
		check(job.Env, "jobs."+name+".env", name, "")
		for i, step := range job.Steps {
			if len(step.Env) > 0 {
				check(step.Env, fmt.Sprintf("jobs.%s.steps[%d].env", name, i), name, step.Name)
			}
		}
	}
	return findings
}

// Match static property and bracket references, skipping expression strings.
var secretToken = regexp.MustCompile(`(?i)'(?:[^']|'')*'|(?:^|[^\w.])(secrets(?:\.([\w-]+)|\[\s*'([\w-]+)'\s*\]))`)
var workflowExpression = regexp.MustCompile(`\$\{\{(?:'(?:[^']|'')*'|[^'}]|\}[^}])*\}\}`)

func namedSecrets(text string) []string {
	if !strings.Contains(text, "${{") || !strings.Contains(strings.ToLower(text), "secrets") {
		return nil
	}
	var keys []string
	for _, expr := range workflowExpression.FindAllString(text, -1) {
		for _, match := range secretToken.FindAllStringSubmatch(expr, -1) {
			if match[1] != "" {
				keys = append(keys, strings.ToUpper(match[2]+match[3]))
			}
		}
	}
	return keys
}

var envUse = regexp.MustCompile(`(?i)(?:\$\{?(?:env:)?|\benv\.)([A-Z_][A-Z_0-9]*)\b`)

// Workflow-wide env is inherited by every job. Attribute a use only where
// a step references the variable or passes it to an action, unless shadowed.
func consumesEnv(job parser.Job, name string) bool {
	if _, ok := job.Env[name]; ok {
		return false
	}
	for _, step := range job.Steps {
		if _, ok := step.Env[name]; ok || isLiteralFalse(step.If) {
			continue
		}
		if step.Uses != "" {
			return true
		}
		for _, match := range envUse.FindAllStringSubmatch(step.Run, -1) {
			if match[1] == name {
				return true
			}
		}
	}
	return false
}

func checkUnprotectedJobSecrets(workflow parser.WorkflowFile) []Finding {
	var findings []Finding
	var inherited []string
	for _, k := range sortedKeys(workflow.Workflow.Env) {
		if len(namedSecrets(workflow.Workflow.Env[k])) > 0 {
			inherited = append(inherited, k)
		}
	}
	for name, job := range workflow.Workflow.Jobs {
		if jobHasEnvironment(job) || job.Uses != "" || isLiteralFalse(job.If) {
			continue
		}
		seen := make(map[string]bool)
		check := func(value, path, step string) {
			for _, key := range namedSecrets(value) {
				if key == "GITHUB_TOKEN" || seen[key] {
					continue
				}
				seen[key] = true
				findings = append(findings, Finding{
					RuleID: "JOB_SECRET_WITHOUT_ENVIRONMENT", RuleName: "Secret Used Without a Job Environment",
					Severity: Low, Category: SecretExposure, FilePath: workflow.Path,
					JobName: name, StepName: step, YAMLPath: path, Evidence: "secrets." + key,
					Description: "This job references a secret without declaring a GitHub environment. Environment approval and deployment restrictions cannot gate it.",
					Remediation: "For sensitive operations, move the secret to a protected GitHub environment and declare that environment on the job.",
				})
			}
		}
		base := "jobs." + name
		for _, k := range inherited {
			if consumesEnv(job, k) {
				check(workflow.Workflow.Env[k], "env."+k, "")
			}
		}
		for _, k := range sortedKeys(job.Env) {
			check(job.Env[k], base+".env."+k, "")
		}
		for i, step := range job.Steps {
			if len(step.Env) == 0 && len(step.With) == 0 && step.EnvExpression == "" && step.WithExpression == "" && !strings.Contains(step.Run, "${{") {
				continue
			}
			if isLiteralFalse(step.If) {
				continue
			}
			path := fmt.Sprintf("%s.steps[%d]", base, i)
			for _, k := range sortedKeys(step.Env) {
				check(step.Env[k], path+".env."+k, step.Name)
			}
			for _, k := range sortedKeys(step.With) {
				if text, ok := step.With[k].(string); ok {
					check(text, path+".with."+k, step.Name)
				}
			}
			check(step.EnvExpression, path+".env", step.Name)
			check(step.WithExpression, path+".with", step.Name)
			check(step.Run, path+".run", step.Name)
		}
	}
	return findings
}
