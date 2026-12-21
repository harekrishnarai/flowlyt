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
	"strings"

	"github.com/harekrishnarai/flowlyt/v2/pkg/linenum"
	"github.com/harekrishnarai/flowlyt/v2/pkg/parser"
)

// CheckOIDCAbuse is the entry point for OIDC token abuse detection.
// It checks for OA-001 (workflow-level id-token:write) and OA-002 (id-token:write without environment scope).
func CheckOIDCAbuse(workflow parser.WorkflowFile) []Finding {
	findings := make([]Finding, 0, 2)
	findings = append(findings, checkOIDCWorkflowLevelPermission(workflow)...)
	findings = append(findings, checkOIDCWithoutEnvironmentScope(workflow)...)
	return findings
}

// checkOIDCWorkflowLevelPermission implements OA-001.
// Flags id-token: write at the workflow level when there is more than 1 job,
// because all jobs inherit the permission even if only one needs OIDC.
func checkOIDCWorkflowLevelPermission(workflow parser.WorkflowFile) []Finding {
	findings := make([]Finding, 0, 1)

	if !hasIDTokenWrite(workflow.Workflow.Permissions) {
		return findings
	}

	// Single-job workflows have no cross-job exposure, so skip them.
	if len(workflow.Workflow.Jobs) <= 1 {
		return findings
	}

	// Locate the workflow-level id-token line so the finding points at it.
	lineNumber := 0
	if len(workflow.Content) > 0 {
		if res := linenum.NewLineMapper(workflow.Content).FindLineNumber(linenum.FindPattern{Value: "id-token"}); res != nil {
			lineNumber = res.LineNumber
		}
	}

	findings = append(findings, Finding{
		RuleID:      "OIDC_WORKFLOW_LEVEL_PERMISSION",
		RuleName:    "OIDC id-token:write at Workflow Level",
		Description: "id-token: write at workflow level exposes all jobs to OIDC token access, enabling privilege escalation via expression injection",
		Severity:    High,
		Category:    PrivilegeEscalation,
		FilePath:    workflow.Path,
		JobName:     "",
		StepName:    "",
		LineNumber:  lineNumber,
		Evidence:    "permissions.id-token: write (workflow-level affects all jobs)",
		Remediation: "Move 'id-token: write' to the specific job that needs it (the deploy job). Remove it from workflow-level permissions.",
	})

	return findings
}

// checkOIDCWithoutEnvironmentScope implements OA-002.
// Flags jobs that have id-token: write in their job-level permissions but no environment: set.
// An environment adds deployment protection rules (required reviewers, wait timers) that scope OIDC claims.
func checkOIDCWithoutEnvironmentScope(workflow parser.WorkflowFile) []Finding {
	var findings []Finding

	for jobID, job := range workflow.Workflow.Jobs {
		if !hasIDTokenWrite(job.Permissions) {
			continue
		}

		if jobHasEnvironment(job) {
			continue
		}

		jobName := job.Name
		if jobName == "" {
			jobName = jobID
		}

		findings = append(findings, Finding{
			RuleID:      "OIDC_WITHOUT_ENVIRONMENT_SCOPE",
			RuleName:    "OIDC id-token:write Without Environment Scope",
			Description: "Job has id-token: write permission but no environment: set, allowing OIDC tokens to be issued without deployment protection rules",
			Severity:    Medium,
			Category:    PrivilegeEscalation,
			FilePath:    workflow.Path,
			JobName:     jobName,
			StepName:    "",
			Evidence:    fmt.Sprintf("job '%s': id-token: write without environment scope", jobName),
			Remediation: "Add 'environment: <name>' to this job so OIDC tokens are scoped to a deployment environment with protection rules (required reviewers, wait timers).",
		})
	}

	return findings
}

// checkOIDCOverpermission implements OIDC_OVERPERMISSION.
//
// Combining id-token: write (which mints a token exchangeable for cloud
// credentials) with contents: write (which can modify the repository) gives a
// compromised step both identity and repository authority. The rule uses
// heuristics for "needed":
//   - id-token is considered needed only when a step uses a known OIDC
//     consumer (cloud login actions, ACTIONS_ID_TOKEN_* variables) or runs a
//     deploy/publish command;
//   - contents: write is considered needed only when a step pushes commits or
//     tags, creates a release, or uses a release/publish action.
//
// Both grants present with neither need -> HIGH. One need satisfied but the
// other not -> MEDIUM. Both needed -> no finding.
func checkOIDCOverpermission(workflow parser.WorkflowFile) []Finding {
	var findings []Finding

	for jobID, job := range workflow.Workflow.Jobs {
		effective := job.Permissions
		if effective == nil {
			effective = workflow.Workflow.Permissions
		}

		idTokenWrite := permissionGrantsWrite(effective, "id-token")
		contentsWrite := permissionGrantsWrite(effective, "contents")
		if !idTokenWrite || !contentsWrite {
			continue
		}

		needsOIDC := jobNeedsOIDC(job)
		needsContents := jobNeedsContentsWrite(job)
		if needsOIDC && needsContents {
			continue
		}

		severity := High
		if needsOIDC || needsContents {
			severity = Medium
		}

		jobName := job.Name
		if jobName == "" {
			jobName = jobID
		}

		lineNumber := 0
		if len(workflow.Content) > 0 {
			mapper := linenum.NewLineMapper(workflow.Content)
			if res := mapper.FindLineNumber(linenum.FindPattern{Value: "id-token"}); res != nil {
				lineNumber = res.LineNumber
			} else if res := mapper.FindLineNumber(linenum.FindPattern{Key: "permissions", Value: "write-all"}); res != nil {
				// write-all shorthand grants id-token without naming it.
				lineNumber = res.LineNumber
			}
		}

		findings = append(findings, Finding{
			RuleID:      "OIDC_OVERPERMISSION",
			RuleName:    "OIDC and Contents Over-permission",
			Description: "Job grants both id-token: write and contents: write although its steps do not need both, giving a compromised step identity and repository write access",
			Severity:    severity,
			Category:    PrivilegeEscalation,
			FilePath:    workflow.Path,
			JobName:     jobName,
			StepName:    "",
			LineNumber:  lineNumber,
			Evidence:    fmt.Sprintf("job '%s': id-token: write + contents: write", jobName),
			Remediation: "Grant id-token: write only to the job that authenticates with OIDC, and contents: write only to the job that pushes or releases.",
		})
	}

	return findings
}

// permissionGrantsWrite reports whether a permissions value grants write on a scope.
// nil means the GitHub default, which is treated as not-explicitly-granted here.
func permissionGrantsWrite(perms interface{}, scope string) bool {
	switch v := perms.(type) {
	case string:
		return strings.EqualFold(v, "write-all")
	case map[string]interface{}:
		for key, val := range v {
			if strings.EqualFold(key, scope) {
				if s, ok := val.(string); ok {
					return strings.EqualFold(s, "write")
				}
			}
		}
	case map[interface{}]interface{}:
		for key, val := range v {
			keyStr, ok := key.(string)
			if !ok || !strings.EqualFold(keyStr, scope) {
				continue
			}
			if s, ok := val.(string); ok {
				return strings.EqualFold(s, "write")
			}
		}
	}
	return false
}

// oidcConsumerFragments are actions that exchange the OIDC token for credentials.
var oidcConsumerFragments = []string{
	"aws-actions/configure-aws-credentials",
	"azure/login",
	"google-github-actions/auth",
	"hashicorp/vault-action",
	"actions/attest-build-provenance",
	"actions/attest",
	"pypa/gh-action-pypi-publish",
	"sigstore/cosign-installer",
	"docker/login-action",
}

// jobNeedsOIDC applies the heuristic described on checkOIDCOverpermission.
func jobNeedsOIDC(job parser.Job) bool {
	for _, step := range job.Steps {
		for _, fragment := range oidcConsumerFragments {
			if strings.Contains(step.Uses, fragment) {
				return true
			}
		}
		if strings.Contains(step.Run, "ACTIONS_ID_TOKEN_REQUEST") ||
			strings.Contains(step.Run, "id_token") ||
			deployCommandPattern.MatchString(step.Run) {
			return true
		}
		for _, value := range step.Env {
			if strings.Contains(value, "ACTIONS_ID_TOKEN") {
				return true
			}
		}
	}
	return false
}

// contentsWriteCommandPattern matches steps that legitimately mutate repository contents.
var contentsWriteCommandPattern = regexp.MustCompile(`(?i)\b(` +
	`git push|git tag|gh release (create|upload)|gh api .*(-X|--method) (POST|PATCH|PUT|DELETE)|` +
	`npm publish|pypi-publish|twine upload|goreleaser release` +
	`)\b`)

// jobNeedsContentsWrite applies the heuristic described on checkOIDCOverpermission.
func jobNeedsContentsWrite(job parser.Job) bool {
	for _, step := range job.Steps {
		if contentsWriteCommandPattern.MatchString(step.Run) {
			return true
		}
		switch {
		case strings.Contains(step.Uses, "softprops/action-gh-release"),
			strings.Contains(step.Uses, "actions/create-release"),
			strings.Contains(step.Uses, "peter-evans/create-pull-request"),
			strings.Contains(step.Uses, "pypa/gh-action-pypi-publish"):
			return true
		}
	}
	return false
}

// hasIDTokenWrite returns true if the given permissions value grants id-token: write access.
// It handles:
//   - nil → false
//   - string "write-all" → true (grants all permissions including id-token)
//   - map[string]interface{} with key "id-token" value "write" → true (case-insensitive key match)
func hasIDTokenWrite(perms interface{}) bool {
	if perms == nil {
		return false
	}

	switch v := perms.(type) {
	case string:
		return strings.EqualFold(v, "write-all")
	case map[string]interface{}:
		for key, val := range v {
			if strings.EqualFold(key, "id-token") {
				if strVal, ok := val.(string); ok && strings.EqualFold(strVal, "write") {
					return true
				}
			}
		}
	// gopkg.in/yaml.v3 may decode map keys as interface{} on some Go versions.
	case map[interface{}]interface{}:
		for key, val := range v {
			if keyStr, ok := key.(string); ok && strings.EqualFold(keyStr, "id-token") {
				if strVal, ok := val.(string); ok && strings.EqualFold(strVal, "write") {
					return true
				}
			}
		}
	}

	return false
}

// jobHasEnvironment returns true when the job has a non-empty environment: field.
// The field can be a plain string (environment: production) or a map with a name key
// (environment: { name: production, url: ... }).
func jobHasEnvironment(job parser.Job) bool {
	if job.Environment == nil {
		return false
	}

	switch v := job.Environment.(type) {
	case string:
		return strings.TrimSpace(v) != ""
	case map[string]interface{}:
		name, ok := v["name"]
		if !ok {
			return false
		}
		if nameStr, ok := name.(string); ok {
			return strings.TrimSpace(nameStr) != ""
		}
		return false
	case map[interface{}]interface{}:
		for key, val := range v {
			if keyStr, ok := key.(string); ok && keyStr == "name" {
				if nameStr, ok := val.(string); ok {
					return strings.TrimSpace(nameStr) != ""
				}
			}
		}
	}

	return false
}
