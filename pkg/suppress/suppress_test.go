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

package suppress

import (
	"os"
	"testing"

	"github.com/harekrishnarai/flowlyt/v2/pkg/rules"
)

const fixture = `# flowlyt: ignore-file[FILE_RULE]
jobs:
  build:
    steps:
      # flowlyt: ignore[ABOVE_RULE, OTHER_RULE]
      - run: echo above
      - run: echo same # flowlyt: ignore[SAME_RULE]
      - run: echo everything # flowlyt: ignore[all]
      - run: echo plain
      - run: echo quoted "# flowlyt: ignore[QUOTED_RULE]"
      - run: echo old # flowlyt: ignore NO_BRACKETS
`

func finding(ruleID string, line int) rules.Finding {
	return rules.Finding{RuleID: ruleID, FilePath: "workflow.yml", LineNumber: line}
}

func TestApplyMarkers(t *testing.T) {
	tests := []struct {
		name     string
		finding  rules.Finding
		expected bool // true when the finding should survive
	}{
		{"file marker suppresses anywhere", finding("FILE_RULE", 10), false},
		{"file marker only for its rule", finding("OTHER_RULE", 10), true},
		{"marker on the line above", finding("ABOVE_RULE", 6), false},
		{"second id in a list", finding("OTHER_RULE", 6), false},
		{"marker two lines above does not apply", finding("ABOVE_RULE", 7), true},
		{"marker on the same line", finding("SAME_RULE", 7), false},
		{"all suppresses every rule", finding("ANY_RULE", 8), false},
		{"marker inside a quoted string is ignored", finding("QUOTED_RULE", 10), true},
		{"marker without brackets is ignored", finding("NO_BRACKETS", 11), true},
		{"unrelated line", finding("SAME_RULE", 10), true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kept, suppressed := Apply([]rules.Finding{tt.finding}, Sources{"workflow.yml": []byte(fixture)}, Options{})
			if tt.expected {
				if len(kept) != 1 || suppressed != 0 {
					t.Fatalf("expected finding to survive, got kept=%d suppressed=%d", len(kept), suppressed)
				}
				return
			}
			if len(kept) != 0 || suppressed != 1 {
				t.Fatalf("expected finding to be suppressed, got kept=%d suppressed=%d", len(kept), suppressed)
			}
		})
	}
}

func TestApplyCountsAndOrder(t *testing.T) {
	findings := []rules.Finding{
		finding("SAME_RULE", 7),
		finding("KEEP", 10),
		finding("FILE_RULE", 3),
		finding("ANY_RULE", 8),
	}

	kept, suppressed := Apply(findings, Sources{"workflow.yml": []byte(fixture)}, Options{})
	if suppressed != 3 {
		t.Errorf("suppressed = %d, want 3", suppressed)
	}
	if len(kept) != 1 || kept[0].RuleID != "KEEP" {
		t.Errorf("kept = %+v, want only KEEP", kept)
	}
}

// TestApplyNoIgnores covers the --no-ignores flag: suppression is skipped and
// every finding is returned untouched.
func TestApplyNoIgnores(t *testing.T) {
	findings := []rules.Finding{
		finding("SAME_RULE", 7),
		finding("FILE_RULE", 3),
	}

	kept, suppressed := Apply(findings, Sources{"workflow.yml": []byte(fixture)}, Options{Disabled: true})
	if suppressed != 0 {
		t.Errorf("suppressed = %d, want 0 with ignores disabled", suppressed)
	}
	if len(kept) != len(findings) {
		t.Errorf("kept = %d findings, want %d", len(kept), len(findings))
	}
}

func TestApplyFallsBackToDisk(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/workflow.yml"
	if err := os.WriteFile(path, []byte(fixture), 0644); err != nil {
		t.Fatal(err)
	}

	kept, suppressed := Apply([]rules.Finding{{RuleID: "SAME_RULE", FilePath: path, LineNumber: 7}}, nil, Options{})
	if suppressed != 1 || len(kept) != 0 {
		t.Errorf("expected disk fallback to suppress the finding, got kept=%d suppressed=%d", len(kept), suppressed)
	}
}
