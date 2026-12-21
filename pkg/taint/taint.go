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

// Package taint implements a minimal, OpenGrep-inspired taint analysis for
// GitHub Actions workflows.
//
// Each job is walked once, in step order, with a segment store of l-values
// (env.NAME, steps.ID.outputs.NAME, needs.JOB.outputs.NAME, matrix.NAME) and their labels
// (CONTEXT, ENV, STEP_OUT, SAFE). Untrusted expression contexts are sources;
// shell interpolation, code evaluation, runner file writes and action inputs
// are sinks. A sink is reported only when its expression carries a tainted label
// and no SAFE label, and it is reported at the expression's own line and
// column rather than at the start of the script block.
//
// The package is independent of the rule engine in pkg/rules: findings use the
// shared rules.Finding model so the CLI can merge them with rule findings
// before suppression, baselining and reporting, but no Rule is registered or
// executed here.
//
// GitLab CI pipelines are not analyzed. The job/step model implemented here is
// specific to GitHub Actions, and GitLab pipelines have no steps[].run
// structure to taint; the CLI therefore only runs the analysis for the GitHub
// platform.
package taint

import (
	"strings"

	"github.com/harekrishnarai/flowlyt/v2/pkg/analysis/jobgraph"
	"github.com/harekrishnarai/flowlyt/v2/pkg/rules"
)

// Label is a bit set describing where a value came from.
type Label uint8

const (
	// Context marks values read directly from an untrusted expression context
	// (github.event.*, github.head_ref, inputs.*).
	Context Label = 1 << iota
	// Env marks values that passed through an env: assignment.
	Env
	// StepOut marks values that passed through a step output.
	StepOut
	// Safe marks values that a sanitizer or an if: equality guard constrained.
	Safe
)

const taintedMask = Context | Env | StepOut

// Tainted reports whether l carries any taint and is not known-safe.
func (l Label) Tainted() bool { return l&taintedMask != 0 && l&Safe == 0 }

// join unions two labels. Safe survives only while no tainted label is
// present: concatenating a sanitized fragment with a tainted one is tainted
// again.
func join(a, b Label) Label {
	out := a | b
	if out&taintedMask != 0 {
		out &^= Safe
	}
	return out
}

// Taint rule IDs. They are deliberately new IDs rather than reuses of the
// pattern-based INJECTION_VULNERABILITY rule: the two detectors have different
// evidence and precision, and consumers may enable or disable them separately.
const (
	RuleContextToRun  = "TAINTED_CONTEXT_TO_RUN"
	RuleContextToEnv  = "TAINTED_CONTEXT_TO_ENV"
	RuleContextToWith = "TAINTED_CONTEXT_TO_WITH"
)

// ruleMeta is the static metadata attached to each taint finding.
type ruleMeta struct {
	name        string
	description string
	severity    rules.Severity
	remediation string
}

var ruleMetaByID = map[string]ruleMeta{
	RuleContextToRun: {
		name:        "Tainted Context in run Script",
		description: "An untrusted expression context is interpolated directly into a shell command, allowing command injection",
		severity:    rules.High,
		remediation: "Pass the value through an environment variable and reference it as \"$VAR\" in the script. JSON encoding is not shell escaping.",
	},
	RuleContextToEnv: {
		name:        "Unsafe Use of Tainted Environment Data",
		description: "An untrusted environment value reaches code loading, shell evaluation or a runner command file",
		severity:    rules.Medium,
		remediation: "Treat environment values as data, not code. Validate values before writing to runner command files.",
	},
	RuleContextToWith: {
		name:        "Tainted Context in with Input",
		description: "An untrusted expression context is passed as an action input, which can be interpreted as code or arguments by the action",
		severity:    rules.Medium,
		remediation: "Validate the input against the action's expected format. Do not interpolate untrusted data into executable scripts.",
	},
}

// store maps normalized l-values to labels for one job.
//
// Keys are lower-cased: GitHub expression property names are case-insensitive,
// and normalizing avoids treating env.FOO and env.foo as different segments.
type store struct {
	segments map[string]Label
	needs    jobgraph.Outputs[Label]
}

func newStore() *store { return &store{segments: make(map[string]Label)} }

func (s *store) set(key string, label Label) {
	key = strings.ToLower(key)
	if label == 0 {
		delete(s.segments, key)
		return
	}
	s.segments[key] = label
}

func (s *store) get(key string) Label {
	return s.segments[strings.ToLower(key)]
}

// resolve maps a dotted expression reference to its label.
func (s *store) resolve(ref string) Label {
	switch {
	case jobgraph.SafeReference(ref):
		return Safe
	case strings.HasPrefix(ref, "needs."):
		label, _ := s.needs.Lookup(ref)
		return label
	case ref == "github.event", strings.HasPrefix(ref, "github.event."), ref == "github.head_ref":
		return Context
	case strings.HasPrefix(ref, "inputs."):
		return Context // workflow_dispatch inputs are attacker-controlled
	default:
		return s.get(ref)
	}
}

// Dedupe drops sinks already reported by INJECTION_VULNERABILITY or
// CROSS_JOB_TAINT. A cross-job finding covers one reference, not a whole line.
//
// Index whole-script findings by step as well as line. The same expression
// in a different job or step is a separate sink, not a duplicate.
func Dedupe(findings, existing []rules.Finding) []rules.Finding {
	if len(findings) == 0 || len(existing) == 0 {
		return findings
	}
	type location struct {
		file string
		line int
	}
	type sink struct{ file, job, step, expr string }
	lines := make(map[location]bool)
	blocks := make(map[sink]bool)
	cross := make(map[sink]bool)
	for _, f := range existing {
		if f.RuleID == "CROSS_JOB_TAINT" {
			// Rule evidence starts with the raw reference in backticks. Its
			// line may point to an earlier mention (e.g. a job-level env).
			ref, rest, ok := strings.Cut(strings.TrimPrefix(f.Evidence, "`"), "` (from ")
			if ok && !strings.Contains(rest, "reaches the condition of job") {
				cross[sink{f.FilePath, f.JobName, f.StepName, ref}] = true
			}
			continue
		}
		if f.RuleID != "INJECTION_VULNERABILITY" {
			continue
		}
		if f.LineNumber > 0 {
			lines[location{f.FilePath, f.LineNumber}] = true
		}
		if f.JobName != "" && f.StepName != "" {
			for _, span := range jobgraph.ExpressionSpans(f.Evidence) {
				blocks[sink{f.FilePath, f.JobName, f.StepName, f.Evidence[span[0]:span[1]]}] = true
			}
		}
	}
	if len(lines) == 0 && len(blocks) == 0 && len(cross) == 0 {
		return findings
	}
	out := make([]rules.Finding, 0, len(findings))
next:
	for _, f := range findings {
		key := sink{f.FilePath, f.JobName, f.StepName, f.Evidence}
		if lines[location{f.FilePath, f.LineNumber}] || blocks[key] {
			continue
		}
		if len(cross) != 0 && (f.RuleID == RuleContextToRun || f.RuleID == RuleContextToWith) {
			for raw := range jobgraph.References(f.Evidence) {
				key.expr = raw
				if cross[key] {
					continue next
				}
			}
		}
		out = append(out, f)
	}
	return out
}
