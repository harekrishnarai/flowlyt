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

func checkUnsoundCondition(workflow parser.WorkflowFile) []Finding {
	return checkConditions(workflow, hasUnsoundLogic, Finding{
		RuleID: "UNSOUND_CONDITION", RuleName: "Unsound Condition Logic",
		Description: " condition contains potentially vulnerable logic patterns",
		Remediation: "Review condition logic for potential bypasses or injection vulnerabilities",
	})
}

func checkUnsoundContains(workflow parser.WorkflowFile) []Finding {
	return checkConditions(workflow, hasVulnerableContains, Finding{
		RuleID: "UNSOUND_CONTAINS", RuleName: "Unsound Contains Logic",
		Description: " condition uses contains() in a way that can be bypassed",
		Remediation: "Use exact string matching or startsWith() instead of contains() for security checks",
	})
}

func checkConditions(workflow parser.WorkflowFile, matches func(string) bool, base Finding) []Finding {
	var findings []Finding
	var mapper *linenum.LineMapper
	base.Severity, base.Category, base.FilePath = High, InjectionAttack, workflow.Path
	for name, job := range workflow.Workflow.Jobs {
		check := func(condition, step string, index int) {
			if condition == "" || !matches(condition) {
				return
			}
			f := base
			f.JobName, f.StepName, f.Evidence = name, step, condition
			if index < 0 {
				f.Description = "Job" + base.Description
			} else {
				f.Description = "Step" + base.Description
				if step == "" {
					f.StepName = fmt.Sprintf("Step %d", index+1)
				}
			}
			if mapper == nil {
				mapper = linenum.NewLineMapper(workflow.Content)
			}
			if loc := mapper.FindLineNumber(linenum.FindPattern{Key: "if", Value: condition}); loc != nil {
				f.LineNumber = loc.LineNumber
			}
			findings = append(findings, f)
		}
		check(job.If, "job_condition", -1)
		for i, step := range job.Steps {
			check(step.If, step.Name, i)
		}
	}
	return findings
}

// unsoundLogicPatterns are compiled once: hasUnsoundLogic runs for every step
// condition in every workflow.
var unsoundLogicPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\$\{\{\s*github\.event\.[^}]*\s*\}\}\s*\|\s*sh`),         // Unquoted github.event piped to shell
	regexp.MustCompile(`(?i)\$\{\{\s*github\.event\.[^}]*\s*\}\}\s*\|\s*bash`),       // Unquoted github.event piped to bash
	regexp.MustCompile(`(?i)eval.*\$\{\{\s*github\.event`),                           // github.event in eval context
	regexp.MustCompile(`(?i)github\.event\.pull_request\.head\.ref.*==.*[^'].*[^']`), // Unquoted ref comparison (not quoted string)
	regexp.MustCompile(`(?i)github\.event\.issue\.title.*==.*[^'].*[^']`),            // Unquoted issue title comparison
	regexp.MustCompile(`(?i)github\.event\.comment\.body.*==.*[^'].*[^']`),           // Unquoted comment body comparison
	regexp.MustCompile(`(?i)\|\|.*always\(\).*github\.event`),                        // Combining always() with event data unsafely
	regexp.MustCompile(`(?i)&&.*\!.*canceled\(\).*github\.event`),                    // Complex negation with event data
}

func hasUnsoundLogic(condition string) bool {
	for _, re := range unsoundLogicPatterns {
		if re.MatchString(condition) {
			return true
		}
	}

	return false
}

// Object filters (labels.*.name) produce arrays: contains checks membership,
// not substrings. Match each call separately, never across adjacent predicates.
var containsCall = regexp.MustCompile(`(?i)\bcontains\s*\(\s*((?:github\.(?:actor|event)|steps\.[\w-]+\.outputs)(?:\.[\w*-]+)*)\s*,\s*'(?:[^']|'')*'\s*\)`)

func hasVulnerableContains(condition string) bool {
	for _, call := range containsCall.FindAllStringSubmatch(condition, -1) {
		if !strings.Contains(call[1], ".*") {
			return true
		}
	}
	return false
}
