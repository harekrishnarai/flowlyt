package taint

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/harekrishnarai/flowlyt/v2/pkg/analysis/jobgraph"
	"github.com/harekrishnarai/flowlyt/v2/pkg/parser"
)

// A quoted shell expansion passes data, not source code. Follow assignments
// to distinguish ordinary consumers from re-evaluation and runner file writes.
func (a *analyzer) checkShellUses(path string, step *parser.Step, job, name string, st *store, guard string) {
	run := step.Run
	if !strings.Contains(run, "$") ||
		!strings.Contains(run, "GITHUB_") && !strings.Contains(run, "eval") && !strings.Contains(run, "sh") {
		return
	}
	locals := make(map[string]Label)
	labelOf := func(node syntax.Node) Label {
		var label Label
		syntax.Walk(node, func(n syntax.Node) bool {
			if p, ok := n.(*syntax.ParamExp); ok {
				name := p.Param.Value
				value, local := locals[name]
				if !local {
					value = st.get("env." + name)
				}
				label = join(label, value)
			}
			return true
		})
		return label
	}
	valueOf := func(node syntax.Node) Label {
		text := run[node.Pos().Offset():node.End().Offset()]
		return join(labelOf(node), evalText(text, st, guard))
	}
	jobgraph.WalkShell(run, func(stmt *syntax.Stmt, call *syntax.CallExpr, target string) {
		if len(call.Args) == 0 {
			for _, assign := range call.Assigns {
				if assign.Name != nil {
					locals[assign.Name.Value] = valueOf(assign)
				}
			}
			return
		}
		command := call.Args[0].Lit()
		sink := command == "eval" || ((command == "bash" || command == "sh" || command == "zsh") && len(call.Args) > 1 && call.Args[1].Lit() == "-c")
		switch target {
		case "$GITHUB_OUTPUT", "${GITHUB_OUTPUT}":
			if step.ID != "" {
				for key, word := range jobgraph.OutputWords(run, call) {
					if label := valueOf(word); label.Tainted() {
						st.set("steps."+step.ID+".outputs."+key, label|StepOut)
					}
				}
			}
		case "$GITHUB_ENV", "${GITHUB_ENV}", "$GITHUB_PATH", "${GITHUB_PATH}":
			sink = true
		}
		if sink && labelOf(call).Tainted() {
			if a.locator == nil {
				a.locator = newLocator(a.workflow.Content)
			}
			evidence := run[stmt.Pos().Offset():stmt.End().Offset()]
			loc := a.locator.statement(path, evidence, int(stmt.Pos().Line()))
			a.record(RuleContextToEnv, path, evidence, job, name, loc)
		}
	})
}
