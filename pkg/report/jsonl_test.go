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
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/harekrishnarai/flowlyt/v2/pkg/rules"
)

func TestJSONLReport(t *testing.T) {
	outputPath := filepath.Join(t.TempDir(), "findings.jsonl")
	result := ScanResult{
		Repository: "test-repo",
		Summary:    ResultSummary{Critical: 1, High: 1, Total: 2},
		Findings: []rules.Finding{
			{
				RuleID:     "RULE_ONE",
				Severity:   rules.Critical,
				FilePath:   ".github/workflows/one.yml",
				LineNumber: 4,
			},
			{
				RuleID:     "RULE_TWO",
				Severity:   rules.High,
				FilePath:   ".github/workflows/two.yml",
				LineNumber: 9,
			},
		},
	}

	generator := NewGenerator(result, "jsonl", false, outputPath)
	if err := generator.Generate(); err != nil {
		t.Fatalf("Generate() error: %v", err)
	}

	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}

	lines := splitNonEmptyLines(string(data))
	if len(lines) != 3 {
		t.Fatalf("expected 2 finding records + 1 summary, got %d lines", len(lines))
	}

	for i, line := range lines {
		var record map[string]interface{}
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("line %d is not JSON: %v", i+1, err)
		}
		if record["schema_version"] != SchemaVersionFinding {
			t.Errorf("line %d schema_version = %v, want %s", i+1, record["schema_version"], SchemaVersionFinding)
		}
	}

	var summary JSONLSummary
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &summary); err != nil {
		t.Fatal(err)
	}
	if summary.Type != "summary" {
		t.Errorf("last record type = %q, want summary", summary.Type)
	}
	if summary.Summary.Total != 2 {
		t.Errorf("summary total = %d, want 2", summary.Summary.Total)
	}

	var first JSONLFinding
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	if first.RuleID != "RULE_ONE" {
		t.Errorf("first finding rule = %q, want RULE_ONE", first.RuleID)
	}
}

func splitNonEmptyLines(s string) []string {
	var lines []string
	for _, line := range strings.Split(s, "\n") {
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}
