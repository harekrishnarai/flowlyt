package jobgraph

import (
	"iter"
	"regexp"
	"strings"
)

// GitHub expression literals escape an apostrophe by doubling it. Neither
// closing braces nor context names inside a literal are expression syntax.
const literal = `'(?:[^']|'')*'`
const reference = `[A-Za-z_][\w-]*(?:\.[\w-]+|\[\s*'[\w-]+'\s*\])+`

var (
	expressionRe = regexp.MustCompile(`\$\{\{(?:` + literal + `|[^'}]|\}[^}])*\}\}`)
	tokenRe      = regexp.MustCompile(`(?i)` + literal + `|` + reference + `|\bhashFiles\s*\(|[()]`)
	indexRe      = regexp.MustCompile(`\[\s*'([\w-]+)'\s*\]`)
	guardRe      = regexp.MustCompile(`^(?:(` + reference + `)\s*==\s*'[\w./-]+'|'[\w./-]+'\s*==\s*(` + reference + `))$`)
)

// ExpressionSpans returns byte ranges, including the Actions delimiters.
func ExpressionSpans(text string) [][]int {
	return expressionRe.FindAllStringIndex(text, -1)
}

func normalizeReference(ref string) string {
	if strings.Contains(ref, "[") {
		ref = indexRe.ReplaceAllString(ref, ".$1")
	}
	return strings.ToLower(ref)
}

// GuardedReference returns only a whole positive comparison to a shell-safe
// string. An equality under negation or in one arm of an OR is not a guarantee.
func GuardedReference(condition string) string {
	condition = strings.TrimSpace(condition)
	if strings.HasPrefix(condition, "${{") && strings.HasSuffix(condition, "}}") {
		condition = strings.TrimSpace(condition[3 : len(condition)-2])
	}
	if match := guardRe.FindStringSubmatch(condition); match != nil {
		return normalizeReference(match[1] + match[2])
	}
	return ""
}

// References yields raw and normalized data references in one expression.
// hashFiles returns a digest; JSON encoding does not escape shell syntax.
func References(expr string) iter.Seq2[string, string] {
	return func(yield func(string, string) bool) {
		depth := 0
		for _, token := range tokenRe.FindAllString(expr, -1) {
			switch {
			case token[0] == '\'':
				continue
			case strings.HasSuffix(token, "("):
				if depth > 0 || token != "(" {
					depth++
				}
			case token == ")":
				if depth > 0 {
					depth--
				}
			case depth == 0:
				if !yield(token, normalizeReference(token)) {
					return
				}
			}
		}
	}
}

// Outputs stores only tainted named job outputs, by job and output name.
type Outputs[T any] map[string]map[string]T

func (o Outputs[T]) Set(job, name string, value T) {
	job = strings.ToLower(job)
	if o[job] == nil {
		o[job] = make(map[string]T)
	}
	o[job][strings.ToLower(name)] = value
}

// Needs exposes just the direct dependencies. Share their completed output
// maps instead of copying every named output for every downstream consumer.
func (o Outputs[T]) Needs(node *Node) Outputs[T] {
	var needs Outputs[T]
	for _, id := range node.Needs {
		key := strings.ToLower(id)
		if vals := o[key]; vals != nil {
			if needs == nil {
				needs = make(Outputs[T])
			}
			needs[key] = vals
		}
	}
	return needs
}

// Lookup resolves a normalized needs.<job>.outputs.<name> reference.
func (o Outputs[T]) Lookup(ref string) (T, bool) {
	if rest, ok := strings.CutPrefix(ref, "needs."); ok {
		if id, name, ok := strings.Cut(rest, ".outputs."); ok {
			v, ok := o[id][name]
			return v, ok
		}
	}
	var zero T
	return zero, false
}
