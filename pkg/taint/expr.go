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

package taint

import (
	"regexp"
	"strings"
)

// expressionRe matches one ${{ ... }} expression. It is compiled once and
// shared by every workflow; (?s) lets an expression span lines in folded
// scalars.
//
// shortcut: the non-greedy body stops at the first }}, so a string literal
// containing }} (for example fromJSON('{"a":{"b":1}}')) ends the expression
// early.
var expressionRe = regexp.MustCompile(`\$\{\{(?s:.*?)\}\}`)

// referenceRe matches dotted context references such as
// github.event.pull_request.title or steps.build.outputs.version. A single
// identifier (a bare function name, for example) is not a reference.
var referenceRe = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)+`)

// guardEqualityRes match `reference == constant` in either order. Only a
// constant right/left side counts: comparing two references constrains
// nothing to a known value.
var guardEqualityRes = []*regexp.Regexp{
	regexp.MustCompile(`(?i)([A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)+)\s*==\s*(?:'[^']*'|"[^"]*"|[0-9]+(?:\.[0-9]+)?|true|false)`),
	regexp.MustCompile(`(?i)(?:'[^']*'|"[^"]*"|[0-9]+(?:\.[0-9]+)?|true|false)\s*==\s*([A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)+)`),
}

// expressions returns the ${{ ... }} spans in text, in source order.
func expressions(text string) []string {
	return expressionRe.FindAllString(text, -1)
}

// guardedReferences returns the references that an if: equality comparison
// constrains to a constant, lower-cased.
//
// This is deliberately a heuristic: `if: github.event.title == 'release'`
// proves the value equals one constant, so interpolating it is safe, while a
// predicate such as contains(...) or startsWith(...) does not. The guard only
// applies to the step that carries it.
func guardedReferences(ifExpr string) map[string]bool {
	if ifExpr == "" {
		return nil
	}
	var guarded map[string]bool
	for _, re := range guardEqualityRes {
		for _, match := range re.FindAllStringSubmatch(ifExpr, -1) {
			if guarded == nil {
				guarded = make(map[string]bool)
			}
			guarded[strings.ToLower(match[1])] = true
		}
	}
	return guarded
}

// stripSanitizers blanks out toJSON(...) and hashFiles(...) call spans so the
// references inside them are not treated as tainted. Offsets are preserved by
// replacing the span with spaces, which keeps the surrounding text intact.
//
// shortcut: parentheses inside quoted arguments are counted, so a string
// argument containing an unbalanced ')' can end the span early.
func stripSanitizers(expr string) string {
	lower := strings.ToLower(expr)
	out := []byte(expr)
	for offset := 0; offset < len(expr); {
		rel := indexSanitizer(lower[offset:])
		if rel < 0 {
			break
		}
		start := offset + rel
		open := strings.IndexByte(expr[start:], '(')
		if open < 0 {
			break
		}
		open += start
		closeIdx := matchingParen(expr, open)
		if closeIdx < 0 {
			break
		}
		for i := start; i <= closeIdx; i++ {
			out[i] = ' '
		}
		offset = closeIdx + 1
	}
	return string(out)
}

// indexSanitizer returns the offset of the next sanitizer call in s, or -1.
func indexSanitizer(s string) int {
	toJSON := strings.Index(s, "tojson(")
	hashFiles := strings.Index(s, "hashfiles(")
	switch {
	case toJSON < 0:
		return hashFiles
	case hashFiles < 0:
		return toJSON
	case toJSON < hashFiles:
		return toJSON
	default:
		return hashFiles
	}
}

// matchingParen returns the index of the ')' closing the '(' at open, or -1.
func matchingParen(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// evalExpression returns the label of one ${{ ... }} expression.
func evalExpression(expr string, st *store, guarded map[string]bool) Label {
	stripped := stripSanitizers(expr)
	var label Label
	for _, ref := range referenceRe.FindAllString(stripped, -1) {
		if guarded[strings.ToLower(ref)] {
			label = join(label, Safe)
			continue
		}
		label = join(label, st.resolve(ref))
	}
	return label
}

// evalText returns the union of the labels of every expression in text.
func evalText(text string, st *store, guarded map[string]bool) Label {
	var label Label
	for _, expr := range expressions(text) {
		label = join(label, evalExpression(expr, st, guarded))
	}
	return label
}
