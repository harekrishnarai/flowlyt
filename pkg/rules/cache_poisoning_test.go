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
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/harekrishnarai/flowlyt/v2/pkg/parser"
)

// helper: build a minimal WorkflowFile from a Workflow struct
func makeWorkflow(w parser.Workflow) parser.WorkflowFile {
	return parser.WorkflowFile{
		Path:     "test.yml",
		Name:     "test.yml",
		Content:  []byte{},
		Workflow: w,
	}
}

func TestReleaseCachePoisoning(t *testing.T) {
	for _, tc := range []struct {
		uses string
		with map[string]any
		want bool
	}{
		{"actions/cache@v4", nil, true},
		{"actions/cache/restore@v4", nil, true},
		{"actions/cache/save@v4", nil, false},
		{"actions/cache-other@v1", nil, false},
		{"actions/cache@v4", map[string]any{"lookup-only": true}, false},
		{"actions/cache/restore@v4", map[string]any{"lookup-only": "${{ true }}"}, false},
		{"astral-sh/setup-uv@v7", nil, true},
		{"astral-sh/setup-uv@v7", map[string]any{"enable-cache": "false"}, false},
		{"astral-sh/setup-uv@v3", map[string]any{"enable-cache": true}, true},
		{"astral-sh/setup-uv@v3", nil, false},
		{"actions/setup-go@v3", nil, false},
		{"actions/setup-go@v3", map[string]any{"cache": "true"}, true},
		{"actions/setup-go@v4.1.0", nil, true},
		{"actions/setup-go@v5", map[string]any{"cache": false}, false},
		{"actions/setup-node@v4", nil, false},
		{"actions/setup-node@v4", map[string]any{"cache": "npm"}, true},
		{"actions/setup-node@v6", nil, true},
		{"actions/setup-node@v6", map[string]any{"package-manager-cache": false}, false},
		{"actions/setup-node@v6", map[string]any{"package-manager-cache": false, "cache": "pnpm"}, true},
		{"actions/setup-python@v5", map[string]any{"cache": "pip"}, true},
		{"actions/setup-python@v5", map[string]any{"cache-dependency-path": "requirements.txt"}, false},
		{"actions/setup-java@v4", map[string]any{"cache": "gradle"}, true},
		{"actions/setup-dotnet@v4", map[string]any{"cache": true}, true},
		{"ruby/setup-ruby@v1", map[string]any{"bundler-cache": true}, true},
	} {
		t.Run(tc.uses, func(t *testing.T) {
			wf := makeWorkflow(parser.Workflow{Jobs: map[string]parser.Job{
				"package": {RunsOn: "ubuntu-latest", Steps: []parser.Step{
					{Uses: tc.uses, With: tc.with},
					{Run: "npm ci && npm publish --provenance"},
				}},
			}})
			got := checkReleaseCachePoisoning(wf)
			if (len(got) != 0) != tc.want {
				t.Fatalf("with %v: want finding %t, got %+v", tc.with, tc.want, got)
			}
		})
	}
}

func TestCacheBeforeCredentialedBuild(t *testing.T) {
	for _, tc := range []struct {
		run, key, value string
		want            bool
	}{
		{"cargo build --release", "CARGO_REGISTRY_TOKEN", "${{ secrets.REGISTRY }}", true},
		{"uv build", "UV_PUBLISH_TOKEN", "${{ secrets.UPLOAD }}", true},
		{"uv build", "UV_PUBLISH_TOKEN", "", false},
		{"uv build", "UV_PUBLISH_TOKEN", "${{ 'secrets.FAKE' }}", false},
		{"uv build", "OTHER", "${{ secrets.FOO }}", false},
		{"echo build", "NPM_TOKEN", "${{ secrets.REGISTRY }}", false},
	} {
		step := parser.Step{Run: tc.run, Env: map[string]string{tc.key: tc.value}}
		if publishesRelease(&step) != tc.want {
			t.Errorf("incorrect release classification for %+v", tc)
		}
	}
}

func TestReleaseCacheScopeAndOrder(t *testing.T) {
	src := []byte(`on: release
jobs:
  test:
    steps:
      - uses: actions/cache/restore@v4
      - run: npm test
  package:
    steps:
      - uses: actions/cache/restore@v4
        name: Restore dependencies
      - uses: pypa/gh-action-pypi-publish@release/v1
      - run: gh release upload v1 dist/*
      - uses: actions/cache@v4
  disabled:
    if: false
    steps:
      - uses: actions/cache@v4
      - run: cargo publish
  self-hosted:
    runs-on: [self-hosted, linux]
    steps:
      - uses: astral-sh/setup-uv@v7
        with:
          enable-cache: auto
      - uses: actions/cache@v4
        if: ${{ false }}
      - run: uv publish
`)
	var workflow parser.Workflow
	if err := yaml.Unmarshal(src, &workflow); err != nil {
		t.Fatal(err)
	}
	got := CheckCachePoisoning(parser.WorkflowFile{Path: "publish.yml", Content: src, Workflow: workflow})
	if len(got) != 1 {
		t.Fatalf("want one restore before publication in the same job, got %+v", got)
	}
	f := got[0]
	if f.RuleID != "RELEASE_CACHE_POISONING" || f.Severity != Medium || f.Category != SupplyChain ||
		f.JobName != "package" || f.StepName != "Restore dependencies" || f.LineNumber != 9 ||
		f.Evidence != "actions/cache/restore@v4" {
		t.Fatalf("wrong release cache finding: %+v", f)
	}
}

func TestReleaseCachePublication(t *testing.T) {
	for _, tc := range []struct {
		step parser.Step
		want bool
	}{
		{parser.Step{Uses: "softprops/action-gh-release@v2"}, true},
		{parser.Step{Uses: "pypa/gh-action-pypi-publish@release/v1"}, true},
		{parser.Step{Run: "python -m twine upload dist/*"}, true},
		{parser.Step{Run: "uv build\nuv publish"}, true},
		{parser.Step{Uses: "docker/build-push-action@v6", With: map[string]any{"push": true}}, true},
		{parser.Step{Uses: "docker/build-push-action@v6"}, false},
		{parser.Step{Uses: "goreleaser/goreleaser-action@v6", With: map[string]any{"args": "release --snapshot"}}, false},
		{parser.Step{Uses: "actions/upload-artifact@v4"}, false},
		{parser.Step{Run: "gh release view v1.0"}, false},
		{parser.Step{Run: "npm publish --dry-run"}, false},
		{parser.Step{Run: "# npm publish\necho 'uv publish'\nnpm run publish-check"}, false},
		{parser.Step{Run: "cargo publish", If: "${{ false }}"}, false},
	} {
		wf := makeWorkflow(parser.Workflow{On: "release", Jobs: map[string]parser.Job{
			"publish": {Steps: []parser.Step{{Uses: "actions/setup-go@v5"}, tc.step}},
		}})
		if got := checkReleaseCachePoisoning(wf); (len(got) != 0) != tc.want {
			t.Errorf("step %+v: want finding %t, got %+v", tc.step, tc.want, got)
		}
	}
}

// ---- CP-001 tests ----

// TestCP001_BroadRestoreKeys: restore-keys contains a line without hashFiles → CP-001 finding
func TestCP001_BroadRestoreKeys(t *testing.T) {
	wf := makeWorkflow(parser.Workflow{
		Jobs: map[string]parser.Job{
			"build": {
				Steps: []parser.Step{
					{
						Name: "Cache npm",
						Uses: "actions/cache@v3",
						With: map[string]interface{}{
							"path":         "~/.npm",
							"key":          "${{ runner.os }}-npm-${{ hashFiles('**/package-lock.json') }}",
							"restore-keys": "${{ runner.os }}-npm-",
						},
					},
				},
			},
		},
	})

	findings := CheckCachePoisoning(wf)

	var cp001 []Finding
	for _, f := range findings {
		if f.RuleID == "CACHE_RESTORE_KEYS_TOO_BROAD" {
			cp001 = append(cp001, f)
		}
	}

	if len(cp001) == 0 {
		t.Fatal("expected CP-001 finding for broad restore-key without hashFiles, got none")
	}
}

// TestCP001_SafeWithHash: restore-keys contains hashFiles on every line → no CP-001 finding
func TestCP001_SafeWithHash(t *testing.T) {
	wf := makeWorkflow(parser.Workflow{
		Jobs: map[string]parser.Job{
			"build": {
				Steps: []parser.Step{
					{
						Name: "Cache npm",
						Uses: "actions/cache@v3",
						With: map[string]interface{}{
							"path":         "~/.npm",
							"key":          "${{ runner.os }}-npm-${{ hashFiles('**/package-lock.json') }}",
							"restore-keys": "${{ runner.os }}-npm-${{ hashFiles('**/package-lock.json') }}",
						},
					},
				},
			},
		},
	})

	findings := CheckCachePoisoning(wf)

	for _, f := range findings {
		if f.RuleID == "CACHE_RESTORE_KEYS_TOO_BROAD" {
			t.Fatalf("unexpected CP-001 finding when hashFiles is present: %s", f.Evidence)
		}
	}
}

// TestCP001_NoRestoreKeys: actions/cache with no restore-keys field at all → no CP-001 finding
func TestCP001_NoRestoreKeys(t *testing.T) {
	wf := makeWorkflow(parser.Workflow{
		Jobs: map[string]parser.Job{
			"build": {
				Steps: []parser.Step{
					{
						Name: "Cache npm",
						Uses: "actions/cache@v4",
						With: map[string]interface{}{
							"path": "~/.npm",
							"key":  "${{ runner.os }}-npm-${{ hashFiles('**/package-lock.json') }}",
						},
					},
				},
			},
		},
	})

	findings := CheckCachePoisoning(wf)

	for _, f := range findings {
		if f.RuleID == "CACHE_RESTORE_KEYS_TOO_BROAD" {
			t.Fatalf("unexpected CP-001 finding when no restore-keys field: %s", f.Evidence)
		}
	}
}

// ---- CP-002 tests ----

// TestCP002_CacheWriteInPR: pull_request workflow with actions/cache@v3 (not restore-only) → CP-002 finding
func TestCP002_CacheWriteInPR(t *testing.T) {
	wf := makeWorkflow(parser.Workflow{
		On: map[string]interface{}{
			"pull_request": nil,
		},
		Jobs: map[string]parser.Job{
			"build": {
				Steps: []parser.Step{
					{
						Name: "Cache deps",
						Uses: "actions/cache@v3",
						With: map[string]interface{}{
							"path": "~/.npm",
							"key":  "${{ runner.os }}-npm-${{ hashFiles('**/package-lock.json') }}",
						},
					},
				},
			},
		},
	})

	findings := CheckCachePoisoning(wf)

	var cp002 []Finding
	for _, f := range findings {
		if f.RuleID == "CACHE_WRITE_IN_PR_WORKFLOW" {
			cp002 = append(cp002, f)
		}
	}

	if len(cp002) == 0 {
		t.Fatal("expected CP-002 finding for cache write in PR workflow, got none")
	}
}

// TestCP002_SafeRestoreOnly: pull_request workflow with actions/cache/restore@v3 → no CP-002 finding
func TestCP002_SafeRestoreOnly(t *testing.T) {
	wf := makeWorkflow(parser.Workflow{
		On: map[string]interface{}{
			"pull_request": nil,
		},
		Jobs: map[string]parser.Job{
			"build": {
				Steps: []parser.Step{
					{
						Name: "Restore cache",
						Uses: "actions/cache/restore@v3",
						With: map[string]interface{}{
							"path": "~/.npm",
							"key":  "${{ runner.os }}-npm-${{ hashFiles('**/package-lock.json') }}",
						},
					},
				},
			},
		},
	})

	findings := CheckCachePoisoning(wf)

	for _, f := range findings {
		if f.RuleID == "CACHE_WRITE_IN_PR_WORKFLOW" {
			t.Fatalf("unexpected CP-002 finding for restore-only action: %s", f.Evidence)
		}
	}
}

// TestCP002_SafePushWorkflow: push workflow (not PR) with cache write → no CP-002 finding
func TestCP002_SafePushWorkflow(t *testing.T) {
	wf := makeWorkflow(parser.Workflow{
		On: map[string]interface{}{
			"push": nil,
		},
		Jobs: map[string]parser.Job{
			"build": {
				Steps: []parser.Step{
					{
						Name: "Cache deps",
						Uses: "actions/cache@v3",
						With: map[string]interface{}{
							"path": "~/.npm",
							"key":  "${{ runner.os }}-npm-${{ hashFiles('**/package-lock.json') }}",
						},
					},
				},
			},
		},
	})

	findings := CheckCachePoisoning(wf)

	for _, f := range findings {
		if f.RuleID == "CACHE_WRITE_IN_PR_WORKFLOW" {
			t.Fatalf("unexpected CP-002 finding for non-PR workflow: %s", f.Evidence)
		}
	}
}
