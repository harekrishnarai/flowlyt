package jobgraph

import (
	"bytes"
	"iter"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// WalkShell visits simple commands with their stdout destination. Actions
// expressions expand before shell parsing; mask them without shifting offsets.
func WalkShell(run string, visit func(*syntax.Stmt, *syntax.CallExpr, string)) {
	var file *syntax.File
	var err error
	if strings.Contains(run, "${{") {
		masked := []byte(run)
		for _, span := range ExpressionSpans(run) {
			for i := span[0]; i < span[1]; i++ {
				if masked[i] != '\n' {
					// Don't extend a preceding shell variable's name.
					masked[i] = '.'
				}
			}
		}
		file, err = syntax.NewParser().Parse(bytes.NewReader(masked), "")
	} else {
		file, err = syntax.NewParser().Parse(strings.NewReader(run), "")
	}
	if err != nil {
		return
	}
	var inherited map[*syntax.Stmt]string
	syntax.Walk(file, func(n syntax.Node) bool {
		stmt, ok := n.(*syntax.Stmt)
		if !ok {
			return true
		}
		target := inherited[stmt]
		for _, redirect := range stmt.Redirs {
			if (redirect.Op == syntax.AppOut || redirect.Op == syntax.RdrOut) && (redirect.N == nil || redirect.N.Value == "1") {
				target = strings.Trim(run[redirect.Word.Pos().Offset():redirect.Word.End().Offset()], `"`)
			}
		}
		switch cmd := stmt.Cmd.(type) {
		case *syntax.CallExpr:
			visit(stmt, cmd, target)
		case *syntax.Block:
			if target != "" {
				if inherited == nil {
					inherited = make(map[*syntax.Stmt]string)
				}
				for _, child := range cmd.Stmts {
					inherited[child] = target
				}
			}
		}
		return true
	})
}

var evalWord = regexp.MustCompile(`\beval\s+`)

// HasShellEval distinguishes the shell builtin from a subcommand or argument.
// Retain the lexical warning if the script cannot be parsed.
func HasShellEval(script string) bool {
	if !strings.Contains(script, "eval") || !evalWord.MatchString(script) {
		return false
	}
	parsed, found := false, false
	WalkShell(script, func(_ *syntax.Stmt, call *syntax.CallExpr, _ string) {
		parsed = true
		if len(call.Args) == 0 {
			return
		}
		switch call.Args[0].Lit() {
		case "eval":
			found = true
		case "command", "builtin", "sh", "bash", "zsh":
			found = found || evalWord.MatchString(script[call.Pos().Offset():call.End().Offset()])
		}
	})
	return found || !parsed
}

var outputName = regexp.MustCompile(`^[\w-]+$`)

// OutputWords yields the static output name and the words contributing to
// its value. Never let a dynamic name or unrelated command taint all outputs.
func OutputWords(run string, call *syntax.CallExpr) iter.Seq2[string, *syntax.Word] {
	return func(yield func(string, *syntax.Word) bool) {
		if len(call.Args) < 2 {
			return
		}
		args := call.Args[1:]
		wordText := func(w *syntax.Word) string {
			return strings.Trim(run[w.Pos().Offset():w.End().Offset()], `"'`)
		}
		separate := false
		switch call.Args[0].Lit() {
		case "echo":
			if flag := args[0].Lit(); flag == "-n" || flag == "-e" || flag == "-E" {
				args = args[1:]
			}
		case "printf":
			switch format := wordText(args[0]); format {
			case `%s\n`, "%s":
				separate = format == `%s\n`
				args = args[1:]
			case `%s=%s\n`, "%s=%s":
				for args = args[1:]; len(args) >= 2; args = args[2:] {
					key := wordText(args[0])
					if outputName.MatchString(key) && !yield(key, args[1]) {
						return
					}
				}
				return
			}
		default:
			return
		}
		var name string
		for i, word := range args {
			if i == 0 || separate {
				key, _, ok := strings.Cut(wordText(word), "=")
				if !ok || !outputName.MatchString(key) {
					continue
				}
				name = key
			}
			if name != "" && !yield(name, word) {
				return
			}
		}
	}
}
