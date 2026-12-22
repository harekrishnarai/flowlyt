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
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	"github.com/harekrishnarai/flowlyt/v2/pkg/rules"
)

// SchemaVersionFinding is the machine-readable schema version carried by the
// JSON envelope and every JSONL record. Consumers should key on it rather than
// on the shape of the payload.
const SchemaVersionFinding = "flowlyt.finding.v1"

// JSONLFinding is one finding record in the newline-delimited JSON output.
type JSONLFinding struct {
	SchemaVersion string `json:"schema_version"`
	rules.Finding
}

// JSONLSummary is the final record of the newline-delimited JSON output. Its
// explicit type discriminator lets consumers tell it apart from a finding.
type JSONLSummary struct {
	SchemaVersion        string                `json:"schema_version"`
	Type                 string                `json:"type"`
	Repository           string                `json:"repository"`
	Summary              ResultSummary         `json:"summary"`
	SuppressedCount      int                   `json:"suppressedCount"`
	GeneratedByAST       int                   `json:"astGeneratedCount"`
	OrganizationCoverage *OrganizationCoverage `json:"organizationCoverage,omitempty"`
}

// generateJSONLReport writes one JSON object per finding followed by a summary
// object, so the output can be streamed and consumed line by line.
func (g *Generator) generateJSONLReport() error {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf) // Encode terminates each record with a newline

	for _, finding := range deduplicateFindings(g.Result.Findings, cleanFilePath) {
		finding.FilePath = cleanFilePath(finding.FilePath)
		if err := encoder.Encode(JSONLFinding{
			SchemaVersion: SchemaVersionFinding,
			Finding:       finding,
		}); err != nil {
			return fmt.Errorf("failed to marshal JSONL finding: %w", err)
		}
	}

	if err := encoder.Encode(JSONLSummary{
		SchemaVersion:        SchemaVersionFinding,
		Type:                 "summary",
		Repository:           g.Result.Repository,
		Summary:              g.Result.Summary,
		SuppressedCount:      g.Result.SuppressedCount,
		GeneratedByAST:       g.Result.GeneratedByAST,
		OrganizationCoverage: g.Result.OrganizationCoverage,
	}); err != nil {
		return fmt.Errorf("failed to marshal JSONL summary: %w", err)
	}

	if g.FilePath != "" {
		if err := os.WriteFile(g.FilePath, buf.Bytes(), 0644); err != nil {
			return fmt.Errorf("failed to write JSONL report to file: %w", err)
		}
		fmt.Fprintf(os.Stderr, "JSONL report written to %s\n", g.FilePath)
		return nil
	}

	_, err := g.out.Write(buf.Bytes())
	return err
}
