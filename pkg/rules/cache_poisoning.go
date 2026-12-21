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
	"strconv"
	"strings"

	"github.com/harekrishnarai/flowlyt/v2/pkg/linenum"
	"github.com/harekrishnarai/flowlyt/v2/pkg/parser"
)

// CheckCachePoisoning checks restore keys, PR writes and release cache exposure.
func CheckCachePoisoning(workflow parser.WorkflowFile) []Finding {
	findings := make([]Finding, 0, 2)
	findings = append(findings, checkBroadRestoreKeys(workflow)...)
	findings = append(findings, checkCacheWriteInPR(workflow)...)
	return append(findings, checkReleaseCachePoisoning(workflow)...)
}

// checkReleaseCachePoisoning reports possible cache inputs to a later publication
// in the same job. A release trigger or job name alone doesn't establish that.
func checkReleaseCachePoisoning(workflow parser.WorkflowFile) []Finding {
	var findings []Finding
	for jobName, job := range workflow.Workflow.Jobs {
		if isLiteralFalse(job.If) {
			continue
		}
		lastPublish := -1
		for i := range job.Steps {
			step := &job.Steps[i]
			if step.Uses == "" || !restoresReleaseCache(step, &job) || isLiteralFalse(step.If) {
				continue
			}

			// Only inspect publish commands for jobs with a restore, once per job.
			if lastPublish < 0 {
				lastPublish = len(job.Steps) - 1
				for lastPublish > i && !publishesRelease(&job.Steps[lastPublish]) {
					lastPublish--
				}
			}
			if i >= lastPublish {
				break
			}

			name := step.Name
			if name == "" {
				name = fmt.Sprintf("Step %d", i+1)
			}
			findings = append(findings, Finding{
				RuleID:      "RELEASE_CACHE_POISONING",
				RuleName:    "Cache Restore Before a Release Step",
				Description: fmt.Sprintf("This step can restore a cache before step %d publishes or builds with publishing credentials. If an untrusted workflow can populate a matching cache, the release could be affected.", lastPublish+1),
				Severity:    Medium,
				Category:    SupplyChain,
				FilePath:    workflow.Path,
				JobName:     jobName,
				StepName:    name,
				LineNumber:  step.UsesLine,
				Evidence:    step.Uses,
				Remediation: "Disable cache restoration in release jobs or isolate publication in a clean job that verifies its inputs.",
			})
		}
	}
	return findings
}

// YAML booleans, quoted inputs and literal Actions expressions are equivalent here.
func literalInput(value any) string {
	if b, ok := value.(bool); ok {
		return strconv.FormatBool(b)
	}
	s, _ := value.(string)
	s = strings.TrimSpace(s)
	if expr, ok := strings.CutPrefix(s, "${{"); ok && strings.HasSuffix(expr, "}}") {
		s = strings.TrimSpace(strings.TrimSuffix(expr, "}}"))
	}
	return strings.ToLower(s)
}

func restoresReleaseCache(step *parser.Step, job *parser.Job) bool {
	action, ref, _ := strings.Cut(step.Uses, "@")
	switch strings.ToLower(action) {
	case "actions/cache", "actions/cache/restore":
		return literalInput(step.With["lookup-only"]) != "true"
	case "astral-sh/setup-uv":
		cache := literalInput(step.With["enable-cache"])
		if cache == "" {
			major, _ := parseSemanticVersion(ref)
			if major > 0 && major < 6 {
				return false
			}
			cache = "auto"
		}
		return cache == "true" || cache == "auto" && !usesSelfHostedRunner(*job)
	case "actions/setup-go":
		if cache := literalInput(step.With["cache"]); cache != "" {
			return cache == "true"
		}
		major, _ := parseSemanticVersion(ref)
		return major == 0 || major >= 4
	case "actions/setup-node":
		switch literalInput(step.With["cache"]) {
		case "npm", "pnpm", "yarn":
			return true
		case "":
			// v5+ can auto-enable caching based on package.json.
			major, _ := parseSemanticVersion(ref)
			return major >= 5 && !isLiteralFalse(step.With["package-manager-cache"])
		}
	case "actions/setup-python":
		switch literalInput(step.With["cache"]) {
		case "pip", "pipenv", "poetry":
			return true
		}
	case "actions/setup-java":
		switch literalInput(step.With["cache"]) {
		case "maven", "gradle", "sbt":
			return true
		}
	case "actions/setup-dotnet":
		return literalInput(step.With["cache"]) == "true"
	case "ruby/setup-ruby":
		return literalInput(step.With["bundler-cache"]) == "true"
	}
	return false
}

// Unlike deployCommandPattern, require a publishing command, not just a
// deployment or a mention of a command in e.g. an echo statement.
var releaseCommand = regexp.MustCompile(`^(?:[A-Za-z_]\w*=\S+\s+)*(?:` +
	`(?:npm|pnpm|yarn(?:\s+npm)?|cargo|poetry|uv|hatch|pdm|flit)\s+publish|` +
	`(?:python3?\s+-m\s+)?twine\s+upload|gh\s+release\s+(?:create|upload)|` +
	`(?:gem|docker)\s+push|goreleaser\s+release|mvn\s+deploy|(?:\./)?gradlew?\s+publish` +
	`)(?:\s|$)`)

var nonPublishingFlags = regexp.MustCompile(`(?:^|\s)(?:--dry-run(?:=true)?|--snapshot|--skip(?:=|\s+)publish|--help|-h)(?:\s|$)`)

// A build can run cached code with publishing credentials even if the
// actual publication happens outside this step.
var packageBuild = regexp.MustCompile(`^(?:uv build|python3? -m build|cargo build|(?:npm|pnpm|yarn) (?:run )?build)(?:\s|$)`)

func hasPublishingSecret(env map[string]string) bool {
	for _, key := range []string{"UV_PUBLISH_TOKEN", "TWINE_PASSWORD", "CARGO_REGISTRY_TOKEN", "NPM_TOKEN", "NODE_AUTH_TOKEN"} {
		if len(namedSecrets(env[key])) > 0 {
			return true
		}
	}
	return false
}

func publishesRelease(step *parser.Step) bool {
	if isLiteralFalse(step.If) {
		return false
	}
	action, _, _ := strings.Cut(step.Uses, "@")
	switch strings.ToLower(action) {
	case "actions/create-release", "actions/upload-release-asset", "softprops/action-gh-release",
		"ncipollo/release-action", "pypa/gh-action-pypi-publish":
		return true
	case "docker/build-push-action":
		return literalInput(step.With["push"]) == "true"
	case "goreleaser/goreleaser-action":
		args, _ := step.With["args"].(string)
		return releaseCommand.MatchString("goreleaser "+args) && !nonPublishingFlags.MatchString(args)
	case "":
		for _, command := range splitShellCommands(step.Run) {
			if !nonPublishingFlags.MatchString(command) && (releaseCommand.MatchString(command) ||
				(packageBuild.MatchString(command) && hasPublishingSecret(step.Env))) {
				return true
			}
		}
	}
	return false
}

// isCacheAction returns true if the uses value refers to any actions/cache variant
// (e.g. actions/cache@v3, actions/cache@v4) but NOT restore-only
// (actions/cache/restore) or save-only (actions/cache/save) sub-actions.
func isCacheAction(uses string) bool {
	return strings.HasPrefix(uses, "actions/cache")
}

// hasPRTrigger returns true if the workflow is triggered by pull_request or
// pull_request_target.
func hasPRTrigger(workflow parser.WorkflowFile) bool {
	on := workflow.Workflow.On
	if on == nil {
		return false
	}

	prTriggers := []string{triggerPullRequest, "pull_request_target"}

	switch v := on.(type) {
	case string:
		for _, t := range prTriggers {
			if v == t {
				return true
			}
		}
	case []interface{}:
		for _, item := range v {
			if s, ok := item.(string); ok {
				for _, t := range prTriggers {
					if s == t {
						return true
					}
				}
			}
		}
	case map[interface{}]interface{}:
		for key := range v {
			if s, ok := key.(string); ok {
				for _, t := range prTriggers {
					if s == t {
						return true
					}
				}
			}
		}
	case map[string]interface{}:
		for key := range v {
			for _, t := range prTriggers {
				if key == t {
					return true
				}
			}
		}
	}

	return false
}

// checkBroadRestoreKeys implements CP-001: CACHE_RESTORE_KEYS_TOO_BROAD.
//
// Detects actions/cache usage where restore-keys contains fallback entries
// with no content hash (hashFiles), which allows cache poisoning from
// branches with attacker-controlled content.
func checkBroadRestoreKeys(workflow parser.WorkflowFile) []Finding {
	var findings []Finding
	lineMapper := linenum.NewLineMapper(workflow.Content)

	for jobName, job := range workflow.Workflow.Jobs {
		for stepIdx, step := range job.Steps {
			if step.Uses == "" || !isCacheAction(step.Uses) {
				continue
			}

			stepName := step.Name
			if stepName == "" {
				stepName = fmt.Sprintf("Step %d", stepIdx+1)
			}

			restoreKeysRaw, ok := step.With["restore-keys"]
			if !ok || restoreKeysRaw == nil {
				continue
			}

			restoreKeys, ok := restoreKeysRaw.(string)
			if !ok {
				continue
			}

			// Check each line of restore-keys for missing hashFiles
			hasBroadKey := false
			var broadExample string
			for _, line := range strings.Split(restoreKeys, "\n") {
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
				if !strings.Contains(line, "hashFiles") {
					hasBroadKey = true
					broadExample = line
					break
				}
			}

			if !hasBroadKey {
				continue
			}

			pattern := linenum.FindPattern{
				Key:   "uses",
				Value: step.Uses,
			}
			lineResult := lineMapper.FindLineNumber(pattern)
			lineNumber := 0
			if lineResult != nil {
				lineNumber = lineResult.LineNumber
			}

			evidence := step.Uses
			if broadExample != "" {
				evidence = step.Uses + " — restore-key without hashFiles: " + broadExample
			}

			findings = append(findings, Finding{
				RuleID:      "CACHE_RESTORE_KEYS_TOO_BROAD",
				RuleName:    "Cache restore-keys Too Broad",
				Description: "Broad restore-keys without content hash enables cache poisoning from PR branches",
				Severity:    Medium,
				Category:    SupplyChain,
				FilePath:    workflow.Path,
				JobName:     jobName,
				StepName:    stepName,
				Evidence:    evidence,
				Remediation: "Add hashFiles() to all restore-keys entries, e.g. ${{ runner.os }}-npm-${{ hashFiles('**/package-lock.json') }}",
				LineNumber:  lineNumber,
			})
		}
	}

	return findings
}

// checkCacheWriteInPR implements CP-002: CACHE_WRITE_IN_PR_WORKFLOW.
//
// Detects actions/cache (write-capable) usage in workflows triggered by
// pull_request or pull_request_target. Restore-only actions
// (actions/cache/restore) are excluded as they cannot write to the cache.
func checkCacheWriteInPR(workflow parser.WorkflowFile) []Finding {
	var findings []Finding
	seen := make(map[string]bool)

	if !hasPRTrigger(workflow) {
		return findings
	}

	lineMapper := linenum.NewLineMapper(workflow.Content)

	for jobName, job := range workflow.Workflow.Jobs {
		// A cache write is only a poisoning risk when the run can actually
		// write the cache. With explicit read-only permissions (the default
		// for fork PRs) the save is a no-op, so don't report it.
		effectivePerms := job.Permissions
		if effectivePerms == nil {
			effectivePerms = workflow.Workflow.Permissions
		}
		if !permsImplyWrite(effectivePerms) {
			continue
		}
		for stepIdx, step := range job.Steps {
			if step.Uses == "" {
				continue
			}

			// actions/cache/restore is read-only; skip it
			if strings.HasPrefix(step.Uses, "actions/cache/restore") {
				continue
			}

			// Must be a cache write action
			if !isCacheAction(step.Uses) {
				continue
			}

			stepName := step.Name
			if stepName == "" {
				stepName = fmt.Sprintf("Step %d", stepIdx+1)
			}

			pattern := linenum.FindPattern{
				Key:   "uses",
				Value: step.Uses,
			}
			lineResult := lineMapper.FindLineNumber(pattern)
			lineNumber := 0
			if lineResult != nil {
				lineNumber = lineResult.LineNumber
			}

			dedupKey := step.Uses + ":" + strconv.Itoa(lineNumber)
			if seen[dedupKey] {
				continue
			}
			seen[dedupKey] = true

			findings = append(findings, Finding{
				RuleID:      "CACHE_WRITE_IN_PR_WORKFLOW",
				RuleName:    "Cache Write in Pull Request Workflow",
				Description: "Writing to the cache from a pull_request workflow can allow untrusted code to poison the cache for future runs",
				Severity:    Low,
				Category:    SupplyChain,
				FilePath:    workflow.Path,
				JobName:     jobName,
				StepName:    stepName,
				Evidence:    step.Uses + " used in a PR-triggered workflow",
				Remediation: "Use actions/cache/restore (read-only) in PR workflows, or restrict cache writes to trusted push/merge triggers",
				LineNumber:  lineNumber,
			})
		}
	}

	return findings
}
