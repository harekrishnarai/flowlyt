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

package setup

import (
	"fmt"
	"strings"
)

// diffContext is the number of unchanged lines shown around each change.
const diffContext = 3

// diffOp is one line of a line-based diff: unchanged, removed or added.
type diffOp struct {
	kind byte // ' ', '-' or '+'
	line string
}

// UnifiedDiff renders a minimal unified diff between oldText and newText. An
// empty string means the texts are identical.
func UnifiedDiff(path, oldText, newText string) string {
	ops := diffOps(splitLines(oldText), splitLines(newText))
	changes := make([]int, 0, len(ops))
	for i, op := range ops {
		if op.kind != ' ' {
			changes = append(changes, i)
		}
	}
	if len(changes) == 0 {
		return ""
	}

	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ %s (planned)\n", path, path)

	// Group changes that are close enough to share one hunk.
	for start := 0; start < len(changes); {
		last := changes[start]
		next := start + 1
		for next < len(changes) && changes[next]-last <= 2*diffContext+1 {
			last = changes[next]
			next++
		}
		hunkStart := max(0, changes[start]-diffContext)
		hunkEnd := min(len(ops), last+diffContext+1)

		oldStart, newStart := lineNumbers(ops[:hunkStart])
		oldCount, newCount := 0, 0
		for _, op := range ops[hunkStart:hunkEnd] {
			switch op.kind {
			case ' ':
				oldCount++
				newCount++
			case '-':
				oldCount++
			case '+':
				newCount++
			}
		}
		fmt.Fprintf(&out, "@@ -%d,%d +%d,%d @@\n", oldStart, oldCount, newStart, newCount)
		for _, op := range ops[hunkStart:hunkEnd] {
			out.WriteByte(op.kind)
			out.WriteString(op.line)
			out.WriteByte('\n')
		}
		start = next
	}
	return out.String()
}

// lineNumbers returns the 1-based old and new line numbers after ops.
func lineNumbers(ops []diffOp) (oldLine, newLine int) {
	oldLine, newLine = 1, 1
	for _, op := range ops {
		switch op.kind {
		case ' ':
			oldLine++
			newLine++
		case '-':
			oldLine++
		case '+':
			newLine++
		}
	}
	return oldLine, newLine
}

// splitLines splits text into lines without a trailing empty element.
func splitLines(text string) []string {
	if text == "" {
		return nil
	}
	lines := strings.Split(text, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// A line diff is quadratic in time and memory. Past this size the LCS table
// would dominate, so show a replacement instead.
const maxDiffLines = 100_000

// diffOps computes a longest-common-subsequence line diff.
func diffOps(a, b []string) []diffOp {
	if len(a) > maxDiffLines || len(b) > maxDiffLines {
		var ops []diffOp
		for _, line := range a {
			ops = append(ops, diffOp{'-', line})
		}
		for _, line := range b {
			ops = append(ops, diffOp{'+', line})
		}
		return ops
	}
	lcs := make([][]int, len(a)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}

	ops := make([]diffOp, 0, len(a)+len(b))
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		switch {
		case a[i] == b[j]:
			ops = append(ops, diffOp{' ', a[i]})
			i++
			j++
		case lcs[i+1][j] >= lcs[i][j+1]:
			ops = append(ops, diffOp{'-', a[i]})
			i++
		default:
			ops = append(ops, diffOp{'+', b[j]})
			j++
		}
	}
	for ; i < len(a); i++ {
		ops = append(ops, diffOp{'-', a[i]})
	}
	for ; j < len(b); j++ {
		ops = append(ops, diffOp{'+', b[j]})
	}
	return ops
}
