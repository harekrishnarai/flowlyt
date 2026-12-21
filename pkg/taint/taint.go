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
// (env.NAME, steps.ID.outputs.NAME, matrix.NAME, inputs.NAME) and their labels
// (CONTEXT, ENV, STEP_OUT, SAFE). Untrusted expression contexts are sources;
// ${{ ... }} expressions embedded in a step's run, env and with values are
// sinks. A sink is reported only when its expression carries a tainted label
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
		remediation: "Pass the value through an environment variable and reference it as \"$VAR\" in the script, or constrain it with an if: equality guard / sanitize it with toJSON()",
	},
	RuleContextToEnv: {
		name:        "Tainted Context in env Value",
		description: "An untrusted expression context is assigned to a step environment variable, which can be injected into later shell commands",
		severity:    rules.Medium,
		remediation: "Reference the untrusted value through the shell environment (\"$VAR\") instead of interpolating it, and validate or sanitize it before use",
	},
	RuleContextToWith: {
		name:        "Tainted Context in with Input",
		description: "An untrusted expression context is passed as an action input, which can be interpreted as code or arguments by the action",
		severity:    rules.Medium,
		remediation: "Sanitize the value (toJSON(), hashFiles()) or pass it through an environment variable that the action reads itself",
	},
}

// store maps normalized l-values to labels for one job.
//
// Keys are lower-cased: GitHub expression property names are case-insensitive,
// and normalizing avoids treating env.FOO and env.foo as different segments.
type store struct {
	segments map[string]Label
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
	key = strings.ToLower(key)
	if label, ok := s.segments[key]; ok {
		return label
	}
	// Step outputs are recorded per step, not per output name, because the
	// output names a step writes are only known at runtime.
	if idx := strings.LastIndex(key, ".outputs."); idx > 0 {
		return s.segments[key[:idx]+".outputs.*"]
	}
	return 0
}

// resolve maps a dotted expression reference to its label.
func (s *store) resolve(ref string) Label {
	ref = strings.ToLower(ref)
	switch {
	case ref == "github.event", strings.HasPrefix(ref, "github.event."), ref == "github.head_ref":
		return Context
	case strings.HasPrefix(ref, "inputs."):
		return Context // workflow_dispatch inputs are attacker-controlled
	default:
		return s.get(ref)
	}
}

// Dedupe drops taint findings already covered by an INJECTION_VULNERABILITY
// finding, so the same expression is not reported twice.
//
// The injection rule reports a whole script block, so a finding counts as
// covering a taint finding when it is for the same file and either the same
// line or contains the taint expression verbatim in its evidence.
func Dedupe(findings, existing []rules.Finding) []rules.Finding {
	if len(findings) == 0 {
		return nil
	}

	type location struct {
		file string
		line int
	}
	byLine := make(map[location]struct{}, len(existing))
	var injectionEvidence []rules.Finding
	for _, f := range existing {
		if f.RuleID != "INJECTION_VULNERABILITY" {
			continue
		}
		byLine[location{file: f.FilePath, line: f.LineNumber}] = struct{}{}
		if f.Evidence != "" {
			injectionEvidence = append(injectionEvidence, f)
		}
	}
	if len(byLine) == 0 && len(injectionEvidence) == 0 {
		return findings
	}

	out := make([]rules.Finding, 0, len(findings))
	for _, f := range findings {
		if _, ok := byLine[location{file: f.FilePath, line: f.LineNumber}]; ok {
			continue
		}
		covered := false
		for _, inj := range injectionEvidence {
			if inj.FilePath == f.FilePath && f.Evidence != "" && strings.Contains(inj.Evidence, f.Evidence) {
				covered = true
				break
			}
		}
		if covered {
			continue
		}
		out = append(out, f)
	}
	return out
}
