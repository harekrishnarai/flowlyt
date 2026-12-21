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
			name:    "context to env",
			fixture: "testdata/vulnerable/context-to-env.yml",
			want:    []wantFinding{{taint.RuleContextToEnv, 9, 18}},
		},
		{
			name:    "context to with",
			fixture: "testdata/vulnerable/context-to-with.yml",
			want:    []wantFinding{{taint.RuleContextToWith, 10, 18}},
		},
		{
			name:    "env propagation",
			fixture: "testdata/vulnerable/env-propagation.yml",
			want: []wantFinding{
				{taint.RuleContextToEnv, 9, 18},
				{taint.RuleContextToRun, 12, 20},
			},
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
			name:    "toJSON sanitizer",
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
			LineNumber: 1,
			Evidence:   "echo \"${{ github.event.pull_request.title }}\"",
		}}
		if got := taint.Dedupe(findings, existing); len(got) != 0 {
			t.Fatalf("got %d findings, want 0: %+v", len(got), got)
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
