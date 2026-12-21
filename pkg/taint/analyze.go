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

package taint

import (
	"bytes"
	"fmt"
	"sort"
	"strings"

	"github.com/harekrishnarai/flowlyt/v2/pkg/parser"
	"github.com/harekrishnarai/flowlyt/v2/pkg/rules"
)

// Analyze runs taint analysis over one parsed GitHub Actions workflow and
// returns its findings. It never mutates workflow.
func Analyze(workflow parser.WorkflowFile) []rules.Finding {
	// Cheap prefilter: a workflow without expressions cannot carry taint.
	if !bytes.Contains(workflow.Content, []byte("${{")) {
		return nil
	}
	a := &analyzer{
		workflow: workflow,
		locator:  newLocator(workflow.Content),
	}
	a.analyze()
	return a.findings
}

// AnalyzeAll runs Analyze over every workflow and concatenates the findings.
func AnalyzeAll(workflows []parser.WorkflowFile) []rules.Finding {
	var findings []rules.Finding
	for _, workflow := range workflows {
		findings = append(findings, Analyze(workflow)...)
	}
	return findings
}

type analyzer struct {
	workflow parser.WorkflowFile
	locator  *locator
	findings []rules.Finding
}

func (a *analyzer) analyze() {
	jobs := a.workflow.Workflow.Jobs
	names := make([]string, 0, len(jobs))
	for name := range jobs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		a.analyzeJob(name, jobs[name])
	}
}

func (a *analyzer) analyzeJob(jobName string, job parser.Job) {
	st := newStore()
	seedEnv(st, a.workflow.Workflow.Env)
	// Matrix before job env: env values commonly interpolate matrix keys.
	a.seedMatrix(job, st)
	seedEnv(st, job.Env)

	// shortcut: only steps inside one job are followed. needs.<job>.outputs and
	// job-level outputs are not modeled, so cross-job flows are missed.
	for i := range job.Steps {
		a.analyzeStep(jobName, i, &job.Steps[i], st)
	}
}

// seedEnv adds env assignments in sorted order so a value that references an
// earlier variable in the same block resolves deterministically. Safe is not
// stored: only taint (and the absence of it) propagates to later steps.
func seedEnv(st *store, env map[string]string) {
	for _, name := range sortedKeys(env) {
		label := evalText(env[name], st, nil) &^ Safe
		st.set("env."+name, label)
	}
}

// seedMatrix records labels for matrix keys. A matrix value can be a scalar, a
// list of candidates or a map (for include entries); all are unioned.
func (a *analyzer) seedMatrix(job parser.Job, st *store) {
	raw, ok := job.Strategy["matrix"]
	if !ok {
		return
	}
	matrix, ok := raw.(map[string]interface{})
	if !ok {
		return
	}
	for _, name := range sortedKeys(matrix) {
		if name == "include" || name == "exclude" {
			continue
		}
		st.set("matrix."+name, evalValue(matrix[name], st)&^Safe)
	}

	includes, ok := matrix["include"].([]interface{})
	if !ok {
		return
	}
	for _, item := range includes {
		entry, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		for _, name := range sortedKeys(entry) {
			label := join(st.get("matrix."+name), evalValue(entry[name], st))
			st.set("matrix."+name, label&^Safe)
		}
	}
}

// evalValue labels an arbitrary YAML value: strings may hold expressions, and
// lists and maps are the union of their elements.
func evalValue(value interface{}, st *store) Label {
	switch v := value.(type) {
	case string:
		return evalText(v, st, nil)
	case []interface{}:
		var label Label
		for _, item := range v {
			label = join(label, evalValue(item, st))
		}
		return label
	case map[string]interface{}:
		var label Label
		for _, key := range sortedKeys(v) {
			label = join(label, evalValue(v[key], st))
		}
		return label
	default:
		return 0
	}
}

func (a *analyzer) analyzeStep(jobName string, index int, step *parser.Step, st *store) {
	stepName := step.Name
	if stepName == "" {
		stepName = fmt.Sprintf("Step %d", index+1)
	}
	guarded := guardedReferences(step.If)

	// env is evaluated before run so the script sees this step's variables. It
	// is also a sink in its own right.
	pending := make(map[string]Label, len(step.Env))
	var envTaint Label
	for _, name := range sortedKeys(step.Env) {
		path := fmt.Sprintf("jobs.%s.steps[%d].env.%s", jobName, index, name)
		label := a.analyzeValue(path, step.Env[name], RuleContextToEnv, jobName, stepName, st, guarded)
		envTaint = join(envTaint, label)
		pending["env."+name] = label &^ Safe
	}
	for name, label := range pending {
		st.set(name, label)
	}

	var runTaint Label
	if step.Run != "" {
		path := fmt.Sprintf("jobs.%s.steps[%d].run", jobName, index)
		runTaint = a.analyzeValue(path, step.Run, RuleContextToRun, jobName, stepName, st, guarded)
	}

	for _, name := range sortedKeys(step.With) {
		value, ok := step.With[name].(string)
		if !ok {
			continue
		}
		path := fmt.Sprintf("jobs.%s.steps[%d].with.%s", jobName, index, name)
		a.analyzeValue(path, value, RuleContextToWith, jobName, stepName, st, guarded)
	}

	// A step's outputs are attributed to the step as a whole.
	//
	// shortcut: which output name a tainted script writes is only known at
	// runtime, so every output of a tainted step is considered tainted at
	// lookup time instead of parsing $GITHUB_OUTPUT writes.
	if step.ID != "" && (runTaint.Tainted() || envTaint.Tainted()) {
		st.set("steps."+step.ID+".outputs.*", join(runTaint, envTaint)&^Safe)
	}
}

// analyzeValue evaluates every expression in text, records a finding for each
// tainted one and returns the union of their labels.
func (a *analyzer) analyzeValue(path, text, ruleID, jobName, stepName string, st *store, guarded map[string]bool) Label {
	if !strings.Contains(text, "${{") {
		return 0
	}
	exprs := expressions(text)
	if len(exprs) == 0 {
		return 0
	}
	locations := a.locator.expressions(path)

	var total Label
	for i, expr := range exprs {
		label := evalExpression(expr, st, guarded)
		total = join(total, label)
		if !label.Tainted() {
			continue
		}
		var loc sourceExpr
		if i < len(locations) {
			loc = locations[i]
		} else {
			loc = a.locator.findText(expr)
		}
		a.record(ruleID, path, expr, jobName, stepName, loc)
	}
	return total
}

// record appends a finding with the shared Finding model used by pkg/rules.
func (a *analyzer) record(ruleID, path, expr, jobName, stepName string, loc sourceExpr) {
	meta := ruleMetaByID[ruleID]
	a.findings = append(a.findings, rules.Finding{
		RuleID:      ruleID,
		RuleName:    meta.name,
		Description: meta.description,
		Severity:    meta.severity,
		Category:    rules.InjectionAttack,
		FilePath:    a.workflow.Path,
		JobName:     jobName,
		StepName:    stepName,
		Evidence:    expr,
		Remediation: meta.remediation,
		LineNumber:  loc.Line,
		EndLine:     loc.Line,
		Column:      loc.Column,
		EndColumn:   loc.EndColumn,
		YAMLPath:    path,
	})
}

// sortedKeys returns a map's keys in sorted order for deterministic output.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
