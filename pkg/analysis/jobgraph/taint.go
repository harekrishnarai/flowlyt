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

package jobgraph

import (
	"fmt"
	"iter"
	"regexp"
	"slices"
	"sort"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/harekrishnarai/flowlyt/v2/pkg/parser"
)

// Taint tracks attacker-controlled data as it moves between jobs.
//
// The unit of tracking is a named slot that can hold a value across a step or
// job boundary:
//
//	step:<job>.<stepID>.<output>   a step output, written via $GITHUB_OUTPUT
//	job:<job>.<output>             a job output, readable as needs.<job>.outputs.<name>
//
// A slot becomes tainted when an untrusted expression reaches it, and taint
// propagates forward along the DAG. Because data only ever flows from a
// dependency to its dependents, visiting jobs in topological order means every
// slot a job reads has already been decided, so one pass is sufficient.

// Origin records where a tainted value entered the workflow.
type Origin struct {
	// JobID and StepName locate the step that introduced the taint.
	JobID    string
	StepName string
	// Expression is the untrusted expression, e.g. github.event.issue.title.
	Expression string
}

// Slot identifies a value that can carry taint between steps or jobs.
type Slot struct {
	Kind   string // "step" or "job"
	JobID  string
	Name   string // step output name, or job output name
	StepID string // set for Kind == "step"
}

func (s Slot) String() string {
	if s.Kind == "step" {
		return fmt.Sprintf("step:%s.%s.%s", s.JobID, s.StepID, s.Name)
	}
	return fmt.Sprintf("job:%s.%s", s.JobID, s.Name)
}

// Flow is one confirmed path from an untrusted source to a dangerous sink that
// crosses a job boundary.
type Flow struct {
	// Origin is where the data became untrusted.
	Origin Origin
	// Carrier is the job output that transported it across the boundary.
	Carrier Slot
	// SinkJob and SinkStep are where it was consumed.
	SinkJob  string
	SinkStep string
	// SinkKind describes how it was consumed, e.g. "run script".
	SinkKind string
	// SinkExpression is the reference that consumed it, e.g.
	// needs.build.outputs.version.
	SinkExpression string
	// Path is the job chain from origin to sink, for explaining the finding.
	Path []string
}

// untrustedContextPattern matches expressions an external actor can influence.
//
// This is deliberately a allowlist of known-attacker-controlled contexts rather
// than "anything under github.event": fields such as github.event.repository.name
// are not attacker-controlled, and treating them as tainted would bury the real
// findings.
var untrustedContextPattern = regexp.MustCompile(`(?i)github\.(?:` +
	`event\.(?:issue|pull_request|comment|discussion|review|head_commit|commits|inputs)\b[\w.\[\]'"-]*` +
	`|head_ref` +
	`|event\.workflow_run\.(?:head_branch|head_commit|display_title)` +
	`)`)

// SafeReference identifies typed values that cannot introduce shell syntax.
func SafeReference(ref string) bool {
	switch ref {
	case "github.event.before", "github.event.after", "github.event.pull_request.base.sha",
		"github.event.pull_request.number", "github.event.issue.number", "github.event.repository.name":
		return true
	}
	return false
}

// Track the actual chain, not every unrelated ancestor of the consumer.
type carrier struct {
	origin Origin
	slot   Slot
	prev   *carrier
}

func (c *carrier) path(sink string) []string {
	path := []string{sink}
	for ; c != nil; c = c.prev {
		path = append(path, c.slot.JobID)
	}
	slices.Reverse(path)
	return path
}

// Analyzer performs cross-job taint propagation over a job graph.
type Analyzer struct {
	graph *Graph
}

// NewAnalyzer prepares an analyzer for a workflow's job graph.
func NewAnalyzer(g *Graph) *Analyzer {
	return &Analyzer{graph: g}
}

// Analyze propagates taint across the graph and returns the flows that reach a
// dangerous sink in a different job from where they originated.
//
// Visit each job once. Only inspect a step if this job consumes a tainted
// dependency or can publish an output to a downstream job.
func (a *Analyzer) Analyze() []Flow {
	var flows []Flow
	outputs := make(Outputs[*carrier])
	for _, jobID := range a.graph.TopologicalOrder() {
		node := a.graph.Nodes[jobID]
		needs := outputs.Needs(node)
		publish := len(node.Dependents) != 0 && len(node.Job.Outputs) != 0
		if len(needs) == 0 && !publish {
			continue
		}
		scope := jobScope{id: jobID, needs: needs}
		for i := range node.Job.Steps {
			step := &node.Job.Steps[i]
			write := publish && step.ID != "" && strings.Contains(step.Run, "GITHUB_OUTPUT") && strings.Contains(step.Run, "${{")
			if len(needs) == 0 && !write {
				continue
			}
			name := step.Name
			if name == "" {
				name = fmt.Sprintf("Step %d", i+1)
			}
			guard := GuardedReference(step.If)
			if len(needs) != 0 {
				flows = scope.appendFlows(flows, step, name, guard)
			}
			if write {
				scope.recordStepOutputs(step, name, guard)
			}
		}
		if publish {
			for name, text := range node.Job.Outputs {
				if c := scope.taintOfText("outputs", text, ""); c != nil {
					slot := Slot{Kind: "job", JobID: jobID, Name: name}
					outputs.Set(jobID, name, &carrier{origin: c.origin, slot: slot, prev: c.prev})
				}
			}
		}
	}

	// Jobs in a dependency cycle are skipped by the topological order. They
	// cannot run on GitHub either, so there is nothing to report for them.

	sort.SliceStable(flows, func(i, j int) bool {
		if flows[i].SinkJob != flows[j].SinkJob {
			return flows[i].SinkJob < flows[j].SinkJob
		}
		return flows[i].SinkExpression < flows[j].SinkExpression
	})
	return flows
}

type jobScope struct {
	id    string
	needs Outputs[*carrier]
	steps map[string]*carrier
}

func (s *jobScope) appendFlows(flows []Flow, step *parser.Step, name, guard string) []Flow {
	for _, text := range stepTexts(step) {
		for raw, ref := range text.references() {
			c, ok := s.needs.Lookup(ref)
			if !ok || ref == guard {
				continue
			}
			flows = append(flows, Flow{
				Origin:         c.origin,
				Carrier:        c.slot,
				SinkJob:        s.id,
				SinkStep:       name,
				SinkKind:       text.kind,
				SinkExpression: raw,
				Path:           c.path(s.id),
			})
		}
	}
	return flows
}

func (s *jobScope) recordStepOutputs(step *parser.Step, name, guard string) {
	WalkShell(step.Run, func(_ *syntax.Stmt, call *syntax.CallExpr, target string) {
		if target != "$GITHUB_OUTPUT" && target != "${GITHUB_OUTPUT}" {
			return
		}
		for key, word := range OutputWords(step.Run, call) {
			value := step.Run[word.Pos().Offset():word.End().Offset()]
			if c := s.taintOfText(name, value, guard); c != nil {
				if s.steps == nil {
					s.steps = make(map[string]*carrier)
				}
				s.steps[strings.ToLower("steps."+step.ID+".outputs."+key)] = c
			}
		}
	})
}

func (text taggedText) references() iter.Seq2[string, string] {
	return func(yield func(string, string) bool) {
		if !strings.Contains(text.value, "${{") {
			// if: alone allows expressions without delimiters.
			if text.kind == "condition" {
				References(text.value)(yield)
			}
			return
		}
		for _, span := range ExpressionSpans(text.value) {
			for raw, ref := range References(text.value[span[0]:span[1]]) {
				if !yield(raw, ref) {
					return
				}
			}
		}
	}
}

func (s *jobScope) taintOfText(step, text, guard string) *carrier {
	for raw, ref := range (taggedText{value: text}).references() {
		if ref == guard || SafeReference(ref) {
			continue
		}
		if strings.HasPrefix(ref, "inputs.") || strings.HasPrefix(ref, "github.") && HasUntrustedExpression(ref) {
			return &carrier{origin: Origin{JobID: s.id, StepName: step, Expression: raw}}
		}
		if c := s.steps[ref]; c != nil {
			return c
		}
		if c, ok := s.needs.Lookup(ref); ok {
			return &carrier{origin: c.origin, prev: c}
		}
	}
	return nil
}

type taggedText struct {
	kind  string
	value string
}

// stepTexts collects the parts of a step where an interpolated value would be
// evaluated.
//
// A value referenced in `env:` is only dangerous once the script uses it, and
// the script is scanned anyway, so env is not treated as a sink on its own —
// that is the documented safe way to pass untrusted data.
func stepTexts(step *parser.Step) []taggedText {
	var texts []taggedText
	if strings.Contains(step.Run, "${{") {
		texts = append(texts, taggedText{kind: "run script", value: step.Run})
	}
	for name, raw := range step.With {
		if s, ok := raw.(string); ok && strings.Contains(s, "${{") {
			texts = append(texts, taggedText{
				kind:  fmt.Sprintf("action input `%s`", name),
				value: s,
			})
		}
	}
	if step.If != "" {
		texts = append(texts, taggedText{kind: "condition", value: step.If})
	}

	if len(texts) > 1 {
		sort.SliceStable(texts, func(i, j int) bool { return texts[i].kind < texts[j].kind })
	}
	return texts
}

// HasUntrustedExpression reports whether a text interpolates an
// attacker-controllable context. Exported for reuse by rules.
func HasUntrustedExpression(text string) bool {
	return untrustedContextPattern.MatchString(text)
}

// ExpressionsIn returns the inner text of every ${{ }} expression, for callers
// that need to inspect them individually.
func ExpressionsIn(text string) []string {
	var out []string
	for _, span := range ExpressionSpans(text) {
		out = append(out, strings.TrimSpace(text[span[0]+3:span[1]-2]))
	}
	return out
}
