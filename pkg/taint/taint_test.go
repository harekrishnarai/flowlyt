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

package taint_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/harekrishnarai/flowlyt/v2/pkg/parser"
	"github.com/harekrishnarai/flowlyt/v2/pkg/rules"
	"github.com/harekrishnarai/flowlyt/v2/pkg/taint"
)

func loadFixture(t *testing.T, path string) parser.WorkflowFile {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	workflow := parser.WorkflowFile{
		Path:    path,
		Name:    filepath.Base(path),
		Content: content,
	}
	if err := parser.ParseWorkflowYAML(&workflow); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return workflow
}

type wantFinding struct {
	ruleID string
	line   int
	column int
}

func TestAnalyze(t *testing.T) {
	tests := []struct {
		name    string
		fixture string
		want    []wantFinding
	}{
		{
			name:    "context to run",
			fixture: "testdata/vulnerable/context-to-run.yml",
			want:    []wantFinding{{taint.RuleContextToRun, 8, 20}},
		},
		{
			name:    "context to shell evaluation through env",
			fixture: "testdata/vulnerable/context-to-env.yml",
			want:    []wantFinding{{taint.RuleContextToEnv, 10, 14}},
		},
		{
			name:    "context to with",
			fixture: "testdata/vulnerable/context-to-with.yml",
			want:    []wantFinding{{taint.RuleContextToWith, 10, 18}},
		},
		{
			name:    "job env propagation",
			fixture: "testdata/vulnerable/env-propagation.yml",
			want:    []wantFinding{{taint.RuleContextToRun, 10, 20}},
		},
		{
			name:    "step output propagation",
			fixture: "testdata/vulnerable/step-output.yml",
			want: []wantFinding{
				{taint.RuleContextToRun, 9, 26},
				{taint.RuleContextToRun, 11, 20},
			},
		},
		{
			name:    "matrix value",
			fixture: "testdata/vulnerable/matrix.yml",
			want:    []wantFinding{{taint.RuleContextToRun, 12, 20}},
		},
		{
			name:    "block scalar range",
			fixture: "testdata/vulnerable/block-run.yml",
			want:    []wantFinding{{taint.RuleContextToRun, 10, 17}},
		},
		{
			name:    "JSON encoding is not shell escaping",
			fixture: "testdata/vulnerable/tojson.yml",
			want:    []wantFinding{{taint.RuleContextToRun, 8, 20}},
		},
		{
			name:    "JSON as data",
			fixture: "testdata/safe/tojson.yml",
		},
		{
			name:    "hashFiles sanitizer",
			fixture: "testdata/safe/hashfiles.yml",
		},
		{
			name:    "if equality guard",
			fixture: "testdata/safe/if-guard.yml",
		},
		{
			name:    "clean workflow",
			fixture: "testdata/safe/clean.yml",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings := taint.Analyze(loadFixture(t, tt.fixture))
			if len(findings) != len(tt.want) {
				t.Fatalf("got %d findings, want %d: %+v", len(findings), len(tt.want), findings)
			}
			for i, want := range tt.want {
				got := findings[i]
				if got.RuleID != want.ruleID {
					t.Errorf("finding %d: RuleID = %q, want %q", i, got.RuleID, want.ruleID)
				}
				if got.LineNumber != want.line {
					t.Errorf("finding %d: LineNumber = %d, want %d", i, got.LineNumber, want.line)
				}
				if got.Column != want.column {
					t.Errorf("finding %d: Column = %d, want %d", i, got.Column, want.column)
				}
				if got.FilePath == "" || got.YAMLPath == "" || got.Evidence == "" || got.Remediation == "" {
					t.Errorf("finding %d: missing required field: %+v", i, got)
				}
				if got.Severity == "" || got.Category != rules.InjectionAttack {
					t.Errorf("finding %d: severity/category = %q/%q", i, got.Severity, got.Category)
				}
			}
		})
	}
}

func TestTaintBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, steps string
		want        string
	}{
		{"quoted data", `- run: printf '%s' "$TITLE"`, ""},
		{"literal", `- run: echo "${{ 'github.event.issue.title' }}"`, ""},
		{"base commit", `- uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.base.sha }}`, ""},
		{"mixed safe and unsafe", `- run: echo "${{ github.event.issue.number || inputs.name }}"`, taint.RuleContextToRun},
		{"push commit ids", `- run: git diff ${{ github.event.before }} ${{ github.event.after }}`, ""},
		{"payload property is not a commit id", `- run: echo "${{ github.event.client_payload.after }}"`, taint.RuleContextToRun},
		{"bracket lookup", `- run: echo "${{ github['event']['issue'].title }}"`, taint.RuleContextToRun},
		{"quoted braces", `- run: echo "${{ format('}}{0}', inputs.data) }}"`, taint.RuleContextToRun},
		{"guard bypass", `- if: inputs.name == 'release' || success()
        run: echo "${{ inputs.name }}"`, taint.RuleContextToRun},
		{"step env does not leak", `- run: echo "$OTHER"
        env:
          OTHER: ${{ inputs.other }}
      - run: echo "${{ env.OTHER }}"`, ""},
		{"restore shadowed job env", `- run: echo "${{ env.TITLE }}"
        env:
          TITLE: constant
      - run: echo "${{ env.TITLE }}"`, taint.RuleContextToRun},
		{"runner file via local", `- run: |
          text=$(printf '%s' "$TITLE")
          echo "RESULT=$text" >> "$GITHUB_ENV"`, taint.RuleContextToEnv},
		{"unrelated runner file write", `- run: |
          echo "$TITLE"
          echo "RESULT=constant" >> "$GITHUB_ENV"`, ""},
		{"literal shell variable", `- run: eval '$TITLE'`, ""},
		{"dynamic action inputs", `- uses: org/action@v1
        with: ${{ fromJSON(inputs.options) }}`, taint.RuleContextToWith},
		{"dynamic environment", `- run: echo done
        env: ${{ fromJSON(inputs.variables) }}`, taint.RuleContextToEnv},
		{"shell startup file", `- run: echo hello
        env:
          BASH_ENV: ${{ inputs.file }}`, taint.RuleContextToEnv},
		{"local overwrite", `- run: |
          foo=$TITLE
          foo=constant
          eval "$foo"`, ""},
		{"same command in different scopes", `- run: eval "$LOCAL"
      - run: eval "$LOCAL"
        env:
          LOCAL: ${{ inputs.text }}`, taint.RuleContextToEnv},
		{"safe sibling output", `- id: produce
        run: |
          echo "secret=$TITLE" >> "$GITHUB_OUTPUT"
          echo "result=clean" >> "$GITHUB_OUTPUT"
      - run: echo "${{ steps.produce.outputs.result }}"`, ""},
		{"unrelated command on same line", `- id: write
        run: echo "$TITLE"; echo "a=constant" >> "$GITHUB_OUTPUT"
      - run: echo "${{ steps.write.outputs.a }}"`, ""},
		{"printf name and value pairs", `- id: write
        run: printf '%s=%s\n' version stable body "$TITLE" >> "$GITHUB_OUTPUT"
      - run: echo "${{ steps.write.outputs.version }} ${{ steps.write.outputs.body }}"`, taint.RuleContextToRun},
		{"adjacent digest", `- id: write
        run: echo "body=$TITLE${{ hashFiles(inputs.path) }}" >> "$GITHUB_OUTPUT"
      - run: echo "${{ steps.write.outputs.body }}"`, taint.RuleContextToRun},
		{"grouped output", `- id: write
        run: |
          { echo "a=constant"; echo "b=$TITLE"; } >> "$GITHUB_OUTPUT"
      - run: echo "${{ steps.write.outputs.a }} ${{ steps.write.outputs.b }}"`, taint.RuleContextToRun},
		{"runner output", `- id: produce
        run: echo "RESULT=$TITLE" >> "$GITHUB_OUTPUT"
      - run: echo "${{ steps.produce.outputs.RESULT }}"`, taint.RuleContextToRun},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := `on: issues
jobs:
  example:
    runs-on: ubuntu-latest
    env:
      TITLE: ${{ github.event.issue.title }}
    steps:
      ` + tc.steps + "\n"
			wf := parser.WorkflowFile{Path: "scope.yml", Content: []byte(input)}
			if err := parser.ParseWorkflowYAML(&wf); err != nil {
				t.Fatal(err)
			}
			got := taint.Analyze(wf)
			if tc.want == "" && len(got) == 0 {
				return
			}
			if len(got) != 1 || got[0].RuleID != tc.want || got[0].LineNumber < 8 {
				t.Fatalf("want %q at sink, got %+v", tc.want, got)
			}
			if tc.name == "same command in different scopes" && got[0].LineNumber != 9 {
				t.Fatalf("wrong step: %+v", got[0])
			}
		})
	}
}

func analyzeJobs(t *testing.T, jobs string) parser.WorkflowFile {
	t.Helper()
	wf := parser.WorkflowFile{Path: "jobs.yml", Content: []byte("on: issues\njobs:\n" + jobs)}
	if err := parser.ParseWorkflowYAML(&wf); err != nil {
		t.Fatal(err)
	}
	return wf
}

func TestNamedJobOutputs(t *testing.T) {
	wf := analyzeJobs(t, `  consume:
    needs: [relay]
    env:
      COMMAND: ${{ needs.relay.outputs.script }}
    steps:
      - run: echo "$COMMAND"
      - run: eval "$COMMAND"
        env:
          COMMAND: safe
      - run: eval "$COMMAND"
      - run: echo "${{ needs.relay.outputs.safe }} ${{ needs.collect.outputs.data }}"
      - uses: example/tool@v1
        with:
          data: ${{ needs['relay'].outputs['script'] }}
  relay:
    needs: collect
    outputs:
      script: ${{ steps.fwd.outputs.code }}
      safe: ${{ steps.fwd.outputs.version }}
    steps:
      - id: fwd
        env:
          VALUE: ${{ needs.collect.outputs.data }}
        run: |
          copy=$(printf '%s' "$VALUE")
          printf '%s\n' "code=$copy" 'version=1' >> "$GITHUB_OUTPUT"
  collect:
    outputs:
      data: ${{ steps.write.outputs.text }}
    steps:
      - id: write
        env:
          BODY: ${{ github.event.issue.body }}
        run: printf 'text=%s\n' "$BODY" >> "${GITHUB_OUTPUT}"
`)
	got := taint.Analyze(wf)
	if len(got) != 2 || got[0].RuleID != taint.RuleContextToEnv || got[0].LineNumber != 12 ||
		got[1].RuleID != taint.RuleContextToWith || got[1].YAMLPath != "jobs.consume.steps[4].with.data" {
		t.Fatalf("want only restored env evaluation and forwarded action input, got %+v", got)
	}
}

func TestJobOutputBoundaries(t *testing.T) {
	wf := analyzeJobs(t, `  source:
    outputs:
      data: ${{ inputs.value }}
      digest: ${{ hashFiles(inputs.value) }}
  consumer:
    needs: source
    steps:
      - if: needs.source.outputs.data == 'release'
        run: echo "${{ needs.source.outputs.data }}"
      - run: echo "${{ needs.source.outputs.digest }} ${{ needs.source.outputs.absent }}"
      - run: echo "${{ needs.source.outputs.data }}"
  unrelated:
    needs: nonexistent
    steps:
      - run: echo "${{ needs.source.outputs.data }}"
  cycle:
    needs: [cycle, source]
    steps:
      - run: echo "${{ needs.source.outputs.data }}"
      - run: echo "${{ inputs.value }}"
`)
	got := taint.Analyze(wf)
	if len(got) != 2 || got[0].YAMLPath != "jobs.consumer.steps[2].run" || got[1].YAMLPath != "jobs.cycle.steps[1].run" {
		t.Fatalf("want only unguarded consumer and local cycle finding, got %+v", got)
	}
}

func TestDedupeCrossJobSinks(t *testing.T) {
	wf := analyzeJobs(t, `  source:
    outputs:
      data: ${{ steps.produce.outputs.data }}
      clean: ${{ steps.produce.outputs.clean }}
    steps:
      - id: produce
        run: |
          echo "data=${{ github.event.issue.title }}" >> "$GITHUB_OUTPUT"
          echo "clean=literal" >> "$GITHUB_OUTPUT"
  publish:
    needs: source
    steps:
      - run: echo "${{ toJSON(needs.source.outputs.data) }} ${{ inputs.other }} ${{ needs.source.outputs.clean }}"
      - run: eval "$TITLE"
        env:
          TITLE: ${{ needs.source.outputs.data }}
  message:
    needs: source
    steps:
      - uses: example/tool@v1
        with:
          data: ${{ needs.source.outputs.data }}
`)
	existing := rules.CheckCrossJobTaint(wf)
	got := taint.Dedupe(taint.Analyze(wf), existing)
	if len(got) != 3 || got[0].JobName != "source" || got[1].Evidence != "${{ inputs.other }}" ||
		got[2].RuleID != taint.RuleContextToEnv || got[2].StepName != "Step 2" {
		t.Fatalf("want producer, independent interpolation and shell eval; got %+v (existing %+v)", got, existing)
	}
}

func TestDedupeAgainstInjectionVulnerability(t *testing.T) {
	workflow := loadFixture(t, "testdata/vulnerable/context-to-run.yml")
	findings := taint.Analyze(workflow)
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}

	t.Run("same line", func(t *testing.T) {
		existing := []rules.Finding{{
			RuleID:     "INJECTION_VULNERABILITY",
			FilePath:   findings[0].FilePath,
			LineNumber: findings[0].LineNumber,
		}}
		if got := taint.Dedupe(findings, existing); len(got) != 0 {
			t.Fatalf("got %d findings, want 0: %+v", len(got), got)
		}
	})

	t.Run("same expression in block evidence", func(t *testing.T) {
		existing := []rules.Finding{{
			RuleID:     "INJECTION_VULNERABILITY",
			FilePath:   findings[0].FilePath,
			JobName:    findings[0].JobName,
			StepName:   findings[0].StepName,
			LineNumber: findings[0].LineNumber - 1,
			Evidence:   "echo \"${{ github.event.pull_request.title }}\"",
		}}
		if got := taint.Dedupe(findings, existing); len(got) != 0 {
			t.Fatalf("got %d findings, want 0: %+v", len(got), got)
		}
	})

	t.Run("same expression in a different step", func(t *testing.T) {
		other := findings[0]
		other.RuleID = "INJECTION_VULNERABILITY"
		other.LineNumber += 3
		other.StepName = "another step"
		if got := taint.Dedupe(findings, []rules.Finding{other}); len(got) != 1 {
			t.Fatal("dropped a distinct sink")
		}
	})

	t.Run("unrelated injection finding", func(t *testing.T) {
		existing := []rules.Finding{{
			RuleID:     "INJECTION_VULNERABILITY",
			FilePath:   "other.yml",
			LineNumber: findings[0].LineNumber,
			Evidence:   "echo other",
		}}
		if got := taint.Dedupe(findings, existing); len(got) != 1 {
			t.Fatalf("got %d findings, want 1", len(got))
		}
	})
}
