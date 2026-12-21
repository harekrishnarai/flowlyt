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

// Package baseline reads and writes fingerprint baselines so a scan can report
// only findings that are new since the baseline was accepted.
package baseline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/harekrishnarai/flowlyt/v2/pkg/report"
	"github.com/harekrishnarai/flowlyt/v2/pkg/rules"
)

// SchemaVersion identifies the baseline file format.
const SchemaVersion = "flowlyt.baseline.v1"

// Entry is one accepted finding.
type Entry struct {
	RuleID      string `json:"rule_id"`
	FilePath    string `json:"file_path"`
	Fingerprint string `json:"fingerprint"`
}

// Baseline is the on-disk document.
type Baseline struct {
	SchemaVersion string  `json:"schema_version"`
	Fingerprints  []Entry `json:"fingerprints"`

	index map[string]struct{}
}

// Fingerprint hashes the identity of a finding: its rule, normalized evidence,
// and normalized file path. Line numbers are deliberately excluded so that
// unrelated edits elsewhere in a file do not invalidate a baseline.
func Fingerprint(f rules.Finding) string {
	parts := []string{
		f.RuleID,
		NormalizeEvidence(f.Evidence),
		NormalizePath(f.FilePath),
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

// NormalizeEvidence collapses whitespace so formatting-only changes do not
// change a fingerprint.
func NormalizeEvidence(evidence string) string {
	return strings.Join(strings.Fields(evidence), " ")
}

// NormalizePath returns the same repository-relative path used by reports.
func NormalizePath(path string) string {
	return report.CleanFilePath(path)
}

// New builds a baseline from findings, sorted and deduplicated by fingerprint.
func New(findings []rules.Finding) *Baseline {
	b := &Baseline{SchemaVersion: SchemaVersion}
	seen := make(map[string]struct{}, len(findings))
	for _, finding := range findings {
		fingerprint := Fingerprint(finding)
		if _, ok := seen[fingerprint]; ok {
			continue
		}
		seen[fingerprint] = struct{}{}
		b.Fingerprints = append(b.Fingerprints, Entry{
			RuleID:      finding.RuleID,
			FilePath:    NormalizePath(finding.FilePath),
			Fingerprint: fingerprint,
		})
	}
	sort.Slice(b.Fingerprints, func(i, j int) bool {
		return b.Fingerprints[i].Fingerprint < b.Fingerprints[j].Fingerprint
	})
	return b
}

// Load reads and validates a baseline file.
func Load(path string) (*Baseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read baseline %s: %w", path, err)
	}

	var b Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("failed to parse baseline %s: %w", path, err)
	}
	if b.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("unsupported baseline schema %q in %s (want %q)", b.SchemaVersion, path, SchemaVersion)
	}
	return &b, nil
}

// Save writes the baseline as indented JSON.
func Save(path string, b *Baseline) error {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to encode baseline: %w", err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0644); err != nil {
		return fmt.Errorf("failed to write baseline %s: %w", path, err)
	}
	return nil
}

// SaveFindings writes a baseline built from findings.
func SaveFindings(path string, findings []rules.Finding) error {
	return Save(path, New(findings))
}

// Contains reports whether a fingerprint was accepted in the baseline.
func (b *Baseline) Contains(fingerprint string) bool {
	if b == nil {
		return false
	}
	if b.index == nil {
		b.index = make(map[string]struct{}, len(b.Fingerprints))
		for _, entry := range b.Fingerprints {
			b.index[entry.Fingerprint] = struct{}{}
		}
	}
	_, ok := b.index[fingerprint]
	return ok
}

// Filter drops findings whose fingerprint is in the baseline and returns the
// remaining findings with the number suppressed.
func (b *Baseline) Filter(findings []rules.Finding) ([]rules.Finding, int) {
	if b == nil {
		return findings, 0
	}

	kept := make([]rules.Finding, 0, len(findings))
	suppressed := 0
	for _, finding := range findings {
		if b.Contains(Fingerprint(finding)) {
			suppressed++
			continue
		}
		kept = append(kept, finding)
	}
	return kept, suppressed
}
