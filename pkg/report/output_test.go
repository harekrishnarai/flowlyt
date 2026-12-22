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

package report

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/harekrishnarai/flowlyt/v2/pkg/rules"
	"github.com/harekrishnarai/flowlyt/v2/pkg/terminal"
)

// captureStdout runs fn with os.Stdout redirected to a pipe and returns
// everything written to it.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()

	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	t.Cleanup(func() { os.Stdout = old })

	fn()

	if err := w.Close(); err != nil {
		t.Fatalf("closing stdout pipe: %v", err)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("reading stdout: %v", err)
	}
	return string(data)
}

func machineResult() ScanResult {
	return ScanResult{
		Repository:     "test-repo",
		ScanTime:       time.Now(),
		Duration:       time.Second,
		WorkflowsCount: 1,
		RulesCount:     2,
		Summary:        ResultSummary{High: 1, Total: 1},
		Findings: []rules.Finding{
			{
				RuleID:      "FLOW-001",
				RuleName:    "Test Rule",
				Description: "Test description",
				Severity:    rules.High,
				Category:    rules.SecretExposure,
				FilePath:    ".github/workflows/test.yml",
				LineNumber:  3,
				Evidence:    "token=supersecretvalue",
			},
		},
	}
}

// TestMachineFormatsWriteOnlyTheirDocumentToStdout pins the contract that
// json, jsonl and sarif leave nothing on stdout but the document itself.
func TestMachineFormatsWriteOnlyTheirDocumentToStdout(t *testing.T) {
	tests := []struct {
		format   string
		validate func(t *testing.T, output string)
	}{
		{
			format: "json",
			validate: func(t *testing.T, output string) {
				t.Helper()
				var doc map[string]interface{}
				if err := json.Unmarshal([]byte(output), &doc); err != nil {
					t.Fatalf("stdout is not a single JSON document: %v\noutput: %q", err, output)
				}
			},
		},
		{
			format: "sarif",
			validate: func(t *testing.T, output string) {
				t.Helper()
				var doc map[string]interface{}
				if err := json.Unmarshal([]byte(output), &doc); err != nil {
					t.Fatalf("stdout is not a single SARIF document: %v\noutput: %q", err, output)
				}
			},
		},
		{
			format: "jsonl",
			validate: func(t *testing.T, output string) {
				t.Helper()
				var records int
				for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
					if line == "" {
						continue
					}
					var record map[string]interface{}
					if err := json.Unmarshal([]byte(line), &record); err != nil {
						t.Fatalf("JSONL line is not valid JSON: %v\nline: %q", err, line)
					}
					records++
				}
				if records == 0 {
					t.Fatal("expected at least one JSONL record")
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.format, func(t *testing.T) {
			output := captureStdout(t, func() {
				if err := NewGenerator(machineResult(), tc.format, false, "").Generate(); err != nil {
					t.Fatalf("Generate(%s): %v", tc.format, err)
				}
			})
			tc.validate(t, output)
			if strings.Contains(output, `"organizationCoverage"`) {
				t.Errorf("single-repository report includes organization coverage: %s", output)
			}
		})
	}
}

func TestTruncateIsRuneSafe(t *testing.T) {
	input := "秘密のテキストです"

	got := truncate(input, 4)
	if !utf8.ValidString(got) {
		t.Fatalf("truncate produced invalid UTF-8: %q", got)
	}
	if width := terminal.DisplayWidth(got); width > 4 {
		t.Fatalf("truncate width = %d, want <= 4 (%q)", width, got)
	}

	// A narrow budget must also stay on rune boundaries.
	if got := truncate(input, 2); !utf8.ValidString(got) {
		t.Fatalf("truncate(2) produced invalid UTF-8: %q", got)
	}
}

func TestReportSnippetsDontRestoreMaskedCredentials(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ci.yml")
	if err := os.WriteFile(path, []byte("name: CI\npassword: never-print-this-value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	result := ScanResult{Findings: []rules.Finding{
		{RuleID: "BROAD_PERMISSIONS", Severity: rules.High, FilePath: path, LineNumber: 1},
		{RuleID: "HARDCODED_SECRET", Severity: rules.Critical, FilePath: path, LineNumber: 2},
	}}
	for _, format := range []string{"json", "cli", "sarif"} {
		out := filepath.Join(dir, "report."+format)
		if err := NewGenerator(result, format, false, out).Generate(); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "never-print-this-value") || !strings.Contains(string(data), "HARDCODED_SECRET") {
			t.Errorf("%s leaked a value or dropped the finding", format)
		}
	}
}

func TestMaskSecretsIsRuneSafe(t *testing.T) {
	input := "秘密のトークンabcdef"
	got := MaskSecrets(input)

	if !utf8.ValidString(got) {
		t.Fatalf("MaskSecrets produced invalid UTF-8: %q", got)
	}
	if !strings.Contains(got, "秘密のト") {
		t.Fatalf("MaskSecrets should keep the visible rune prefix, got %q", got)
	}
	if !strings.Contains(got, "cdef") {
		t.Fatalf("MaskSecrets should keep the visible rune suffix, got %q", got)
	}
}

func TestCLIReportHonorsOutputFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.txt")

	output := captureStdout(t, func() {
		if err := NewGenerator(machineResult(), "cli", false, path).Generate(); err != nil {
			t.Fatalf("Generate: %v", err)
		}
	})
	if output != "" {
		t.Fatalf("stdout should be empty when writing to a file, got %q", output)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading report file: %v", err)
	}
	if !strings.Contains(string(data), "Flowlyt") {
		t.Fatalf("report file does not look like a CLI report:\n%s", data)
	}
}
