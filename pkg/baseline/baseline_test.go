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

package baseline

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/harekrishnarai/flowlyt/v2/pkg/rules"
)

func finding(ruleID, evidence, path string) rules.Finding {
	return rules.Finding{RuleID: ruleID, Evidence: evidence, FilePath: path, LineNumber: 4}
}

func TestFingerprintNormalizesFormatting(t *testing.T) {
	a := finding("RULE", "curl  x | bash", "/repo/.github/workflows/ci.yml")
	b := finding("RULE", "  curl x\n | bash ", ".github/workflows/ci.yml")
	if Fingerprint(a) != Fingerprint(b) {
		t.Errorf("fingerprints differ for equivalent findings: %s vs %s", Fingerprint(a), Fingerprint(b))
	}

	c := finding("OTHER", "curl x | bash", "/repo/.github/workflows/ci.yml")
	if Fingerprint(a) == Fingerprint(c) {
		t.Error("different rules must produce different fingerprints")
	}
}

func TestSaveLoadFilterRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "baseline.json")

	accepted := []rules.Finding{
		finding("RULE_A", "danger one", "/repo/.github/workflows/a.yml"),
		finding("RULE_B", "danger two", "/repo/.github/workflows/b.yml"),
	}
	if err := SaveFindings(path, accepted); err != nil {
		t.Fatalf("SaveFindings() error: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var raw struct {
		SchemaVersion string  `json:"schema_version"`
		Fingerprints  []Entry `json:"fingerprints"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("baseline is not valid JSON: %v", err)
	}
	if raw.SchemaVersion != SchemaVersion {
		t.Errorf("schema_version = %q, want %q", raw.SchemaVersion, SchemaVersion)
	}
	if len(raw.Fingerprints) != len(accepted) {
		t.Errorf("fingerprints = %d, want %d", len(raw.Fingerprints), len(accepted))
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}

	current := append([]rules.Finding{}, accepted...)
	current = append(current,
		finding("RULE_A", "a new problem", "/repo/.github/workflows/a.yml"),
		finding("RULE_C", "danger three", "/repo/.github/workflows/c.yml"),
	)
	kept, suppressed := loaded.Filter(current)
	if suppressed != len(accepted) {
		t.Errorf("suppressed = %d, want %d", suppressed, len(accepted))
	}
	if len(kept) != 2 {
		t.Fatalf("kept = %d findings, want 2: %+v", len(kept), kept)
	}
	if kept[0].RuleID != "RULE_A" || kept[1].RuleID != "RULE_C" {
		t.Errorf("kept = %+v, want the two new findings", kept)
	}
}

func TestLoadRejectsUnknownSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(path, []byte(`{"schema_version":"v0","fingerprints":[]}`), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for an unknown schema version")
	}
}

func TestNewDeduplicatesAndSorts(t *testing.T) {
	f := finding("RULE", "same", "/repo/.github/workflows/ci.yml")
	b := New([]rules.Finding{f, f, finding("RULE", "other", "/repo/.github/workflows/ci.yml")})
	if len(b.Fingerprints) != 2 {
		t.Fatalf("fingerprints = %d, want 2", len(b.Fingerprints))
	}
	if b.Fingerprints[0].Fingerprint > b.Fingerprints[1].Fingerprint {
		t.Error("entries are not sorted by fingerprint")
	}
}
