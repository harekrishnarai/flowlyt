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

// githubHostedRunnerPattern matches GitHub-hosted image labels. GitHub adds
// images regularly (ubuntu-24.04, macos-14, windows-2025, ...), so the family
// shape is matched instead of a hardcoded list that goes stale and reports
// real hosted runners as unknown.
var githubHostedRunnerPattern = regexp.MustCompile(`(?i)^(?:` +
	`ubuntu-(?:slim|(?:latest|\d+\.\d+)(?:-arm(?:64)?|-xl|-\d+-cores?)?)|` +
	`windows-(?:latest|\d+)(?:-vs\d+)?(?:-arm(?:64)?|-\d+core)?|` +
	`macos-(?:latest|\d+)(?:-intel|-large|-xlarge)?|xcode-\d+)$`)

var suspiciousRunner = regexp.MustCompile(`(?i)self-hosted.*(?:production|internal|private)|runner-\d+`)

// Combine possible labels with max: an explicit self-hosted option matters
// even when other branches or matrix rows are unresolved.
type runnerKind int

const (
	runnerManaged runnerKind = iota
	runnerUnknown
	runnerSelfHosted
)

func isJobUsingSelfHostedRunner(job parser.Job) bool {
	return classifyRunner(job.RunsOn, job.Strategy["matrix"]) != runnerManaged
}

func classifyRunner(value, matrix any) runnerKind {
	switch v := value.(type) {
	case nil:
		return runnerManaged // Reusable workflow call, no local runner.
	case map[string]any:
		// Groups can contain larger GitHub-hosted runners too.
		if v["labels"] != nil {
			return classifyRunner(v["labels"], matrix)
		}
	case []any:
		kind := runnerManaged
		for _, label := range v {
			kind = max(kind, classifyRunner(label, matrix))
		}
		return kind
	case string:
		label := strings.TrimSpace(v)
		if !strings.Contains(label, "${{") {
			return literalRunner(label)
		}
		if strings.HasPrefix(label, "${{") && strings.HasSuffix(label, "}}") && !strings.Contains(label[3:], "${{") {
			return runnerExpression(label[3:len(label)-2], matrix, 0)
		}
	}
	return runnerUnknown
}

func literalRunner(label string) runnerKind {
	if strings.EqualFold(label, "self-hosted") {
		return runnerSelfHosted
	}
	if githubHostedRunnerPattern.MatchString(label) {
		return runnerManaged
	}
	lower := strings.ToLower(label)
	for _, prefix := range []string{"namespace-profile-", "nscloud-", "buildjet-", "actuated-"} {
		if strings.HasPrefix(lower, prefix) {
			return runnerManaged
		}
	}
	return runnerUnknown
}

// In a || chain each operand can supply the label, but in an && chain
// only the final operand can supply a truthy label. Ignore operators inside
// strings and parentheses until we analyze that operand.
func runnerExpression(expr string, matrix any, depth int) runnerKind {
	expr = strings.TrimSpace(expr)
	if depth > 32 || len(expr) < 2 {
		return runnerUnknown
	}
	quoted := false
	level, start := 0, 0
	kind := runnerManaged
	for i := 0; i < len(expr); i++ {
		if expr[i] == '\'' {
			quoted = !quoted
		} else if !quoted {
			switch expr[i] {
			case '(', '[':
				level++
			case ')', ']':
				level--
				if level < 0 {
					return runnerUnknown
				}
			case '&', '|':
				if level == 0 && i+1 < len(expr) && expr[i+1] == expr[i] {
					if expr[i] == '|' {
						kind = max(kind, runnerExpression(expr[start:i], matrix, depth+1))
					}
					start = i + 2
					i++
				}
			}
		}
	}
	if quoted || level != 0 {
		return runnerUnknown
	}
	if start != 0 {
		return max(kind, runnerExpression(expr[start:], matrix, depth+1))
	}
	if expr[0] == '(' && expr[len(expr)-1] == ')' {
		return runnerExpression(expr[1:len(expr)-1], matrix, depth+1)
	}
	if expr[0] == '\'' && expr[len(expr)-1] == '\'' && !strings.Contains(expr[1:len(expr)-1], "'") {
		return literalRunner(expr[1 : len(expr)-1])
	}
	if m, ok := matrix.(map[string]any); ok {
		if path, ok := strings.CutPrefix(expr, "matrix."); ok {
			return matrixRunner(m, path)
		}
		if key, ok := strings.CutPrefix(expr, "matrix['"); ok && strings.HasSuffix(key, "']") {
			return matrixRunner(m, strings.TrimSuffix(key, "']"))
		}
	}
	return runnerUnknown
}

func matrixRunner(matrix map[string]any, path string) runnerKind {
	axis, rest, nested := strings.Cut(path, ".")
	kind := runnerManaged
	found := false
	add := func(value any) {
		if nested {
			for key := range strings.SplitSeq(rest, ".") {
				obj, _ := value.(map[string]any)
				value = obj[key]
			}
		}
		found = true
		if value == nil {
			kind = max(kind, runnerUnknown)
		} else {
			kind = max(kind, classifyRunner(value, nil))
		}
	}
	if values, ok := matrix[axis].([]any); ok {
		for _, value := range values {
			add(value)
		}
	} else if matrix[axis] != nil {
		kind = runnerUnknown
	}
	if rows, ok := matrix["include"].([]any); ok {
		for _, row := range rows {
			obj, _ := row.(map[string]any)
			if value, exists := obj[axis]; exists {
				add(value)
			}
		}
	} else if matrix["include"] != nil {
		kind = max(kind, runnerUnknown)
	}
	if !found {
		return runnerUnknown
	}
	return kind
}

func getRunsOnValue(job parser.Job) string {
	value := job.RunsOn
	if config, ok := value.(map[string]any); ok {
		value = config["labels"]
		if value == nil {
			value = config["group"]
		}
	}
	switch v := value.(type) {
	case string:
		return v
	case []any:
		labels := make([]string, 0, len(v))
		for _, label := range v {
			if s, ok := label.(string); ok {
				labels = append(labels, s)
			}
		}
		return strings.Join(labels, ", ")
	}
	return fmt.Sprint(value)
}

// checkRunnerLabels validates GitHub-hosted and self-hosted runner labels
func checkRunnerLabels(workflow parser.WorkflowFile) []Finding {
	var findings []Finding

	lineMapper := linenum.NewLineMapper(workflow.Content)

	for jobName, job := range workflow.Workflow.Jobs {
		if job.RunsOn == nil {
			continue
		}
		if config, ok := job.RunsOn.(map[string]any); ok && config["labels"] == nil {
			continue // A group name isn't a runner label.
		}
		runsOnStr := getRunsOnValue(job)
		if strings.Contains(runsOnStr, "${{") {
			continue
		}

		if runsOnStr != "" {
			// Check for suspicious self-hosted runner patterns
			if suspiciousRunner.MatchString(runsOnStr) {
				lineResult := lineMapper.FindLineNumber(linenum.FindPattern{
					Key:   "runs-on",
					Value: runsOnStr,
				})

				lineNumber := 0
				if lineResult != nil {
					lineNumber = lineResult.LineNumber
				}

				findings = append(findings, Finding{
					RuleID:      "RUNNER_LABEL_VALIDATION",
					RuleName:    "Runner Label Validation",
					Description: "Potentially insecure self-hosted runner configuration detected",
					Severity:    Medium,
					Category:    Misconfiguration,
					FilePath:    workflow.Path,
					JobName:     jobName,
					Evidence:    runsOnStr,
					LineNumber:  lineNumber,
					Remediation: "Use specific, well-managed self-hosted runner labels or GitHub-hosted runners",
				})
			}

			// Check for unknown runner labels (not GitHub-hosted and not self-hosted format).
			// Skip dynamic matrix expressions like ${{ matrix.os }} — these are valid at runtime.
			if classifyRunner(job.RunsOn, nil) == runnerUnknown {
				lineResult := lineMapper.FindLineNumber(linenum.FindPattern{
					Key:   "runs-on",
					Value: runsOnStr,
				})

				lineNumber := 0
				if lineResult != nil {
					lineNumber = lineResult.LineNumber
				}

				findings = append(findings, Finding{
					RuleID:      "RUNNER_LABEL_VALIDATION",
					RuleName:    "Runner Label Validation",
					Description: "Unknown runner label that may not exist or be misconfigured",
					Severity:    Low,
					Category:    Misconfiguration,
					FilePath:    workflow.Path,
					JobName:     jobName,
					Evidence:    runsOnStr,
					LineNumber:  lineNumber,
					Remediation: "Verify runner label exists and is properly configured",
				})
			}
		}
	}

	return findings
}

// An actor identifies who triggered a run, not who controls its inputs.
const (
	actorLogin = `\bgithub(?:\.(?:actor|triggering_actor)|\[\s*['"](?:actor|triggering_actor)['"]\s*\])`
	actorID    = `\bgithub(?:\.actor_id|\[\s*['"]actor_id['"]\s*\])`
	botLogin   = `['"][a-z0-9_-]+\[bot\]['"]`
	// GitHub.com Dependabot and Renovate accounts, not arbitrary user IDs.
	botID = `(?:['"](?:49699333|29139614)['"]|\b(?:49699333|29139614)\b)`
)

var botCondition = regexp.MustCompile(`(?i)(?:` +
	actorLogin + `\s*[!=]=\s*` + botLogin + `|` + botLogin + `\s*[!=]=\s*` + actorLogin + `(?:\s|$|[)&|])|` +
	actorID + `\s*[!=]=\s*` + botID + `|` + botID + `\s*[!=]=\s*` + actorID + `(?:\s|$|[)&|])|` +
	`\b(?:contains|endsWith)\(\s*` + actorLogin + `\s*,\s*['"](?:bot|\[bot\])['"]\s*\))`)

func checkBotIdentity(workflow parser.WorkflowFile) []Finding {
	var findings []Finding
	for name, job := range workflow.Workflow.Jobs {
		check := func(condition, step string, index int) {
			if condition == "" || !botCondition.MatchString(condition) {
				return
			}
			path := "jobs." + name
			if index >= 0 {
				path += fmt.Sprintf(".steps[%d]", index)
			}
			findings = append(findings, Finding{
				RuleID:      "BOT_IDENTITY_CHECK",
				RuleName:    "Bot Identity Check",
				Description: "Checking the triggering actor's bot identity does not establish the origin of the code or input.",
				Severity:    Medium, Category: AccessControl,
				FilePath: workflow.Path, JobName: name, StepName: step, YAMLPath: path + ".if",
				Evidence:    "Bot identity comparison in if condition",
				Remediation: "Verify the source repository and revision before running privileged operations.",
			})
		}
		check(job.If, "", -1)
		for i, step := range job.Steps {
			check(step.If, step.Name, i)
		}
	}
	return findings
}
