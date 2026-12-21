package main

import (
	"bytes"
	"testing"

	"github.com/urfave/cli/v2"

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

// Usage errors must never reach stdout: it carries machine-readable reports
// and, for `flowlyt mcp`, the JSON-RPC protocol stream.
func TestUsageErrorsStayOffStdout(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{name: "app", args: []string{"flowlyt", "--badflag"}},
		{name: "subcommand", args: []string{"flowlyt", "scan", "--badflag"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			app := &cli.App{
				Name:     "flowlyt",
				Writer:   &out,
				Commands: []*cli.Command{{Name: "scan", Action: func(*cli.Context) error { return nil }}},
			}
			installUsageErrorHandler(app)

			if err := app.Run(tt.args); err == nil {
				t.Fatal("expected an error for an unknown flag")
			}
			if out.Len() != 0 {
				t.Errorf("usage error wrote %q to stdout, want nothing", out.String())
			}
		})
	}
}
