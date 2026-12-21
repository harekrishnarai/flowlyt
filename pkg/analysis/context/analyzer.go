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

package context

import (
	"strings"

	"github.com/harekrishnarai/flowlyt/v2/pkg/parser"
)

// Severity levels used when adjusting and comparing findings.
const (
	severityCritical = "CRITICAL"
	severityMedium   = "MEDIUM"
)

// severityRank orders severities for comparison (higher = more severe).
func severityRank(s string) int {
	switch strings.ToUpper(s) {
	case severityCritical:
		return 4
	case "HIGH":
		return 3
	case severityMedium:
		return 2
	case "LOW":
		return 1
	default: // INFO / unknown
		return 0
	}
}

// WorkflowContext holds contextual information about a workflow
type WorkflowContext struct {
	Intent            WorkflowIntent
	TriggerRisk       TriggerRisk
	PermissionNeeds   PermissionNeeds
	GrantedPerms      map[string]string
	HasUntrustedInput bool
	IsTrusted         bool
}

// ContextAnalyzer provides comprehensive workflow context analysis
type ContextAnalyzer struct {
	intentDetector  *IntentDetector
	permAnalyzer    *PermissionAnalyzer
	triggerAnalyzer *TriggerAnalyzer
}

// NewContextAnalyzer creates a new context analyzer
func NewContextAnalyzer() *ContextAnalyzer {
	return &ContextAnalyzer{
		intentDetector:  NewIntentDetector(),
		permAnalyzer:    NewPermissionAnalyzer(),
		triggerAnalyzer: NewTriggerAnalyzer(),
	}
}

// Analyze performs comprehensive context analysis on a workflow
func (ca *ContextAnalyzer) Analyze(workflow *parser.Workflow) *WorkflowContext {
	return &WorkflowContext{
		Intent:            ca.intentDetector.DetectIntent(workflow),
		TriggerRisk:       ca.triggerAnalyzer.AnalyzeRisk(workflow),
		PermissionNeeds:   ca.permAnalyzer.AnalyzeNeeds(workflow),
		GrantedPerms:      ca.permAnalyzer.GetGrantedPermissions(workflow),
		HasUntrustedInput: ca.triggerAnalyzer.HasUntrustedInput(workflow),
		IsTrusted:         ca.triggerAnalyzer.IsTrustedTrigger(workflow),
	}
}

// AdjustSeverity adjusts finding severity based on workflow context
func (ca *ContextAnalyzer) AdjustSeverity(ruleID string, baseSeverity string, ctx *WorkflowContext) string {
	switch ruleID {
	case "BROAD_PERMISSIONS":
		return ca.adjustBroadPermissions(baseSeverity, ctx)

	case "STALE_ACTION_REFS":
		return ca.adjustStaleActionRefs(baseSeverity, ctx)

	case "ARTIPACKED_VULNERABILITY":
		return ca.adjustArtipacked(baseSeverity, ctx)

	case "INJECTION_FLAW", "SHELL_SCRIPT_ISSUES":
		return ca.adjustInjection(baseSeverity, ctx)

	case "PR_TARGET_ABUSE", "DANGEROUS_WRITE_OPERATION":
		// Always critical - no adjustment
		return severityCritical

	case "REPO_JACKING_VULNERABILITY", "CACHE_POISONING", "UNSOUND_CONTAINS":
		// Supply chain issues - keep high for all workflows
		return baseSeverity

	case "UNTRUSTED_TRIGGER":
		// Untrusted/external triggers are lower risk on read-only workflows, but
		// never raise severity here (e.g. workflow_dispatch starts at INFO).
		if ctx.Intent.IsReadOnly() && severityRank(baseSeverity) > severityRank("LOW") {
			return "LOW"
		}
		return baseSeverity

	default:
		// Default context-aware adjustment for other rules
		return ca.adjustDefault(baseSeverity, ctx)
	}
}

// adjustDefault provides default context-aware adjustment for unhandled rules
func (ca *ContextAnalyzer) adjustDefault(severity string, ctx *WorkflowContext) string {
	// Don't downgrade CRITICAL findings by default
	if severity == severityCritical {
		return severity
	}

	// For read-only workflows without untrusted input, downgrade non-critical findings
	if ctx.Intent.IsReadOnly() && !ctx.HasUntrustedInput {
		switch severity {
		case "HIGH":
			return severityMedium
		case severityMedium:
			return "LOW"
		}
	}

	// For trusted triggers (tags, releases), slightly downgrade non-critical
	// workflows, but keep HIGH for critical ones.
	if ctx.IsTrusted && severity == "HIGH" && !ctx.Intent.IsCritical() {
		return severityMedium
	}

	return severity
}

// adjustBroadPermissions adjusts severity for BROAD_PERMISSIONS findings
func (ca *ContextAnalyzer) adjustBroadPermissions(baseSeverity string, ctx *WorkflowContext) string {
	// An explicit write-all grant is the finding the rule exists to report.
	// The workflow's apparent read-only intent must never downgrade it.
	if grantsWriteAll(ctx.GrantedPerms) {
		return baseSeverity
	}

	// If workflow is read-only and doesn't need permissions, downgrade to INFO
	if ctx.Intent.IsReadOnly() && ctx.PermissionNeeds.IsEmpty() {
		return "INFO"
	}

	// If workflow doesn't actually need permissions, downgrade to LOW
	if ctx.PermissionNeeds.IsEmpty() {
		return "LOW"
	}

	// If workflow is critical (deploy/release), keep HIGH
	if ctx.Intent.IsCritical() {
		return "HIGH"
	}

	// If workflow has untrusted input, keep HIGH
	if ctx.HasUntrustedInput {
		return "HIGH"
	}

	// Otherwise downgrade to MEDIUM
	return severityMedium
}

// adjustStaleActionRefs adjusts severity for STALE_ACTION_REFS findings
func (ca *ContextAnalyzer) adjustStaleActionRefs(baseSeverity string, ctx *WorkflowContext) string {
	// Critical workflows (deploy/release) should use commit SHAs
	if ctx.Intent.IsCritical() {
		return "HIGH"
	}

	// Read-only workflows (tests) can use tags
	if ctx.Intent.IsReadOnly() {
		return severityMedium
	}

	// Workflows with untrusted input should use commit SHAs
	if ctx.HasUntrustedInput {
		return "HIGH"
	}

	// Otherwise it's acceptable
	return severityMedium
}

// adjustArtipacked adjusts severity for ARTIPACKED_VULNERABILITY findings.
//
// The rule already encodes real exploitability in baseSeverity: HIGH only when
// the job uploads an artifact that can include the .git directory (where
// actions/checkout persists its token), otherwise a LOW hardening note. The
// presence of untrusted input does NOT make credential persistence more
// exploitable, so context must never raise severity here — it may only
// downgrade cases where the persisted token is clearly intentional.
func (ca *ContextAnalyzer) adjustArtipacked(baseSeverity string, ctx *WorkflowContext) string {
	// A genuine exposure (HIGH: .git can be packed into an artifact) stays HIGH
	// regardless of intent — having write permissions does not make leaking the
	// token into a downloadable artifact acceptable.
	if baseSeverity == "HIGH" || baseSeverity == severityCritical {
		return baseSeverity
	}

	// For the LOW/MEDIUM hardening case, treat it as informational when the
	// persisted token is clearly intended (write permissions, or a trusted
	// release-style workflow).
	if ctx.GrantedPerms != nil {
		if contents, ok := ctx.GrantedPerms["contents"]; ok && contents == "write" {
			return "INFO"
		}
	}
	if ctx.IsTrusted && ctx.Intent.IsCritical() {
		return "INFO"
	}

	return baseSeverity
}

// adjustInjection adjusts severity for injection findings
func (ca *ContextAnalyzer) adjustInjection(baseSeverity string, ctx *WorkflowContext) string {
	// If workflow has untrusted input, keep CRITICAL
	if ctx.HasUntrustedInput {
		return severityCritical
	}

	// If workflow is trusted, downgrade slightly
	if ctx.IsTrusted {
		return "HIGH"
	}

	// Keep base severity
	return baseSeverity
}

// ShouldSuppress determines if a finding should be suppressed
func (ca *ContextAnalyzer) ShouldSuppress(ruleID string, ctx *WorkflowContext) bool {
	switch ruleID {
	case "BROAD_PERMISSIONS":
		// An explicit write-all grant is never suppressed: a workflow that
		// asks for every write permission is the rule's target regardless of
		// what its steps appear to need.
		if grantsWriteAll(ctx.GrantedPerms) {
			return false
		}
		// Suppress for read-only workflows with no permission needs
		return ctx.Intent.IsReadOnly() && ctx.PermissionNeeds.IsEmpty()

	case "ARTIPACKED_VULNERABILITY":
		// Suppress for trusted workflows that don't handle untrusted input.
		// The token exposure via persist-credentials is only exploitable if an
		// attacker can read .git/config from an uploaded artifact or step output.
		return ctx.IsTrusted && !ctx.HasUntrustedInput

	default:
		return false
	}
}

// grantsWriteAll reports whether the granted permissions include an explicit
// write-all grant, at workflow or job level (stored under the "_all" key by
// PermissionAnalyzer.GetGrantedPermissions).
func grantsWriteAll(granted map[string]string) bool {
	return strings.EqualFold(granted["_all"], "write-all")
}

// GetRiskScore calculates a numeric risk score (0-100) for a workflow
func (ca *ContextAnalyzer) GetRiskScore(ctx *WorkflowContext) int {
	score := 0

	// Intent risk
	switch ctx.Intent {
	case IntentRelease:
		score += 40
	case IntentDeploy:
		score += 35
	case IntentReadWrite:
		score += 20
	case IntentReadOnly:
		score += 5
	}

	// Trigger risk
	switch ctx.TriggerRisk {
	case RiskCritical:
		score += 40
	case RiskHigh:
		score += 25
	case RiskMedium:
		score += 15
	case RiskLow:
		score += 5
	}

	// Untrusted input adds risk
	if ctx.HasUntrustedInput {
		score += 20
	}

	// Permission needs add risk
	if !ctx.PermissionNeeds.IsEmpty() {
		score += 10
	}

	// Cap at 100
	if score > 100 {
		score = 100
	}

	return score
}

// GetRecommendations provides context-aware recommendations
func (ca *ContextAnalyzer) GetRecommendations(ctx *WorkflowContext) []string {
	recommendations := []string{}

	// Intent-based recommendations
	if ctx.Intent.IsCritical() {
		recommendations = append(recommendations,
			"Use commit SHAs for all actions in critical workflows",
			"Declare explicit permissions with minimal scope")
	}

	// Trigger-based recommendations
	if ctx.HasUntrustedInput {
		recommendations = append(recommendations,
			"Use persist-credentials: false for checkout actions",
			"Validate and sanitize all inputs before use",
			"Avoid using secrets in workflows with untrusted input")
	}

	// Permission-based recommendations
	if !ctx.PermissionNeeds.IsEmpty() && len(ctx.GrantedPerms) == 0 {
		recommendations = append(recommendations, "Declare explicit permissions instead of using defaults")
	}

	return recommendations
}
