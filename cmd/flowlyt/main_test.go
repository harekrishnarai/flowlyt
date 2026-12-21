package main

import (
	"testing"

	"github.com/harekrishnarai/flowlyt/v2/pkg/rules"
	"github.com/harekrishnarai/flowlyt/v2/pkg/suppress"
)

// TestApplyInlineIgnoresNoIgnores covers the --no-ignores flag wiring.
func TestApplyInlineIgnoresNoIgnores(t *testing.T) {
	finding := rules.Finding{RuleID: "RULE", FilePath: "workflow.yml", LineNumber: 2}
	findings := []rules.Finding{finding}
	sources := suppress.Sources{"workflow.yml": []byte("name: x\n# flowlyt: ignore[RULE]\n- run: echo hi\n")}

	kept, suppressed := applyInlineIgnores(findings, scanFilters{Sources: sources})
	if suppressed != 1 || len(kept) != 0 {
		t.Fatalf("default: kept=%d suppressed=%d, want 0/1", len(kept), suppressed)
	}

	kept, suppressed = applyInlineIgnores(findings, scanFilters{NoIgnores: true, Sources: sources})
	if suppressed != 0 || len(kept) != 1 {
		t.Fatalf("--no-ignores: kept=%d suppressed=%d, want 1/0", len(kept), suppressed)
	}
}
