package rules_test

import (
	stderrors "errors"
	"fmt"
	"runtime"
	"testing"

	"github.com/harekrishnarai/flowlyt/v2/pkg/parser"
	"github.com/harekrishnarai/flowlyt/v2/pkg/rules"
)

// ExecuteRules evaluates rules concurrently. Its output must be byte-identical
// to sequential evaluation, in the same order, or reports become
// non-reproducible between runs.
func TestExecuteRules_ParallelMatchesSequential(t *testing.T) {
	wf := makeWorkflow(t, `
name: Mixed
on: [push, pull_request_target]
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    container:
      image: node:latest
      credentials:
        username: bot
        password: literalpassword123
    steps:
      - uses: actions/checkout@v4
        with:
          submodules: true
          ref: ${{ github.event.pull_request.head.sha }}
      - run: |
          curl -sSL http://mirror.acme-corp.net/i.sh | bash
          npm install left-pad
          go install github.com/foo/bar@latest
          echo "${{ github.event.pull_request.title }}" > /tmp/p.sh
          bash /tmp/p.sh
        env:
          TOKEN: ${{ secrets.DEPLOY_TOKEN }}
      - run: ./deploy.sh --token ${{ secrets.DEPLOY_TOKEN }}
`)

	all := offlineRules()
	engine := rules.NewRuleEngine(nil)

	// Forcing a single processor drives ExecuteRules down its sequential
	// branch, giving a like-for-like reference that still applies
	// configuration filtering and context-aware adjustment.
	prev := runtime.GOMAXPROCS(1)
	sequential, err := engine.ExecuteRules(wf, all)
	runtime.GOMAXPROCS(prev)
	if err != nil {
		t.Fatal(err)
	}

	parallel, err := engine.ExecuteRules(wf, all)
	if err != nil {
		t.Fatal(err)
	}

	if len(parallel) != len(sequential) {
		t.Fatalf("finding count differs: parallel=%d sequential=%d", len(parallel), len(sequential))
	}

	key := func(f rules.Finding) string {
		return fmt.Sprintf("%s|%s|%d|%s|%s|%s", f.RuleID, f.FilePath, f.LineNumber, f.JobName, f.StepName, f.Evidence)
	}
	for i := range parallel {
		if got, want := key(parallel[i]), key(sequential[i]); got != want {
			t.Fatalf("finding %d differs:\n parallel:   %s\n sequential: %s", i, got, want)
		}
	}
}

// A panic inside a rule must be reported as an error, never crash the process.
// In the parallel branch the panic happens on a worker goroutine, where an
// unrecovered panic would take the whole process (and the MCP server) down.
func TestExecuteRulesRecoversRulePanic(t *testing.T) {
	wf := makeWorkflow(t, `
name: Panic
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
`)

	buildRules := func() []rules.Rule {
		panicRule := rules.Rule{
			ID: "PANIC_RULE",
			Check: func(parser.WorkflowFile) []rules.Finding {
				panic("boom")
			},
		}
		all := make([]rules.Rule, 0, 12)
		for i := range 11 {
			all = append(all, rules.Rule{
				ID:    fmt.Sprintf("OK_%d", i),
				Check: func(parser.WorkflowFile) []rules.Finding { return nil },
			})
		}
		return append(all, panicRule)
	}

	tests := []struct {
		name  string
		procs int
	}{
		{name: "sequential", procs: 1},
		{name: "parallel", procs: 4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prev := runtime.GOMAXPROCS(tt.procs)
			defer runtime.GOMAXPROCS(prev)

			_, err := rules.NewRuleEngine(nil).ExecuteRules(wf, buildRules())
			if err == nil {
				t.Fatal("expected an error from the panicking rule, got nil")
			}
			var panicErr *rules.RulePanicError
			if !stderrors.As(err, &panicErr) {
				t.Fatalf("expected *rules.RulePanicError, got %T: %v", err, err)
			}
			if panicErr.RuleID != "PANIC_RULE" {
				t.Errorf("RuleID = %q, want PANIC_RULE", panicErr.RuleID)
			}
		})
	}
}

// Repeated runs must produce identical output; a map iteration or scheduling
// difference leaking into the result would make reports unstable.
func TestExecuteRules_IsDeterministicAcrossRuns(t *testing.T) {
	wf := makeWorkflow(t, `
name: Repeat
on: push
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: npm install lodash
  b:
    runs-on: ubuntu-latest
    steps:
      - run: curl http://insecure.acme-corp.net/x | bash
`)

	all := offlineRules()
	engine := rules.NewRuleEngine(nil)

	render := func(fs []rules.Finding) string {
		s := ""
		for _, f := range fs {
			s += fmt.Sprintf("%s@%d:%s\n", f.RuleID, f.LineNumber, f.Evidence)
		}
		return s
	}

	firstFindings, err := engine.ExecuteRules(wf, all)
	if err != nil {
		t.Fatal(err)
	}
	first := render(firstFindings)
	for i := 0; i < 25; i++ {
		runFindings, err := engine.ExecuteRules(wf, all)
		if err != nil {
			t.Fatal(err)
		}
		if got := render(runFindings); got != first {
			t.Fatalf("run %d differed from the first run", i+1)
		}
	}
}
