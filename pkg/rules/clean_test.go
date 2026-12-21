package rules_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/harekrishnarai/flowlyt/v2/pkg/rules"
)

// Hardened workflows must not produce HIGH or CRITICAL findings. Advisory
// hardening notes (LOW/INFO) are fine, but a clean workflow reported as a
// serious vulnerability is a false positive that erodes trust in the report.
func TestCleanWorkflowsHaveNoHighOrCriticalFindings(t *testing.T) {
	paths, err := filepath.Glob("testdata/clean/*.yml")
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 10 {
		t.Fatalf("expected 10 hardened fixtures under testdata/clean, found %d", len(paths))
	}

	engine := rules.NewRuleEngine(nil)
	allRules := rules.StandardRules()

	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			content, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			workflow := makeWorkflow(t, string(content))
			workflow.Path = path

			findings, err := engine.ExecuteRules(workflow, allRules)
			if err != nil {
				t.Fatal(err)
			}
			for _, finding := range findings {
				if finding.Severity == rules.High || finding.Severity == rules.Critical {
					t.Errorf("false positive %s (%s): %s", finding.RuleID, finding.Severity, finding.Evidence)
				}
			}
		})
	}
}
