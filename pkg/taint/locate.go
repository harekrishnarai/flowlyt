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
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/harekrishnarai/flowlyt/v2/pkg/analysis/jobgraph"
)

// sourceExpr is one ${{ ... }} expression located in the raw workflow.
type sourceExpr struct {
	Text      string
	Line      int
	Column    int
	EndColumn int
}

// locator maps YAML paths to scalar nodes and resolves expression spans to
// exact source positions.
//
// The parsed workflow structs carry no offsets, so the raw content is indexed
// once. A scalar's decoded value is searched for in the corresponding source
// region, which yields the byte offset of each expression, and the offset is
// converted to a line/column pair.
type locator struct {
	lines        []string
	nodes        map[string]*yaml.Node
	nodeLines    []int
	expressionAt map[string][]sourceExpr
}

// newLocator builds a locator for content. It returns nil when the content is
// not valid YAML; callers then fall back to text search for locations.
func newLocator(content []byte) *locator {
	var doc yaml.Node
	if err := yaml.Unmarshal(content, &doc); err != nil {
		return nil
	}
	l := &locator{
		lines:        strings.Split(string(content), "\n"),
		nodes:        make(map[string]*yaml.Node),
		expressionAt: make(map[string][]sourceExpr),
	}
	l.collect(&doc, "")
	sort.Ints(l.nodeLines)
	return l
}

// collect walks the YAML tree, recording every node's line (to bound a
// scalar's source region) and each scalar that contains an expression.
func (l *locator) collect(node *yaml.Node, path string) {
	if node == nil {
		return
	}
	l.nodeLines = append(l.nodeLines, node.Line)
	switch node.Kind {
	case yaml.DocumentNode:
		for _, child := range node.Content {
			l.collect(child, path)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			key, value := node.Content[i], node.Content[i+1]
			childPath := joinPath(path, key.Value)
			l.collect(key, childPath)
			l.collect(value, childPath)
		}
	case yaml.SequenceNode:
		for i, child := range node.Content {
			l.collect(child, fmt.Sprintf("%s[%d]", path, i))
		}
	default:
		if node.Kind == yaml.ScalarNode && (strings.HasSuffix(path, ".run") || strings.Contains(node.Value, "${{")) {
			l.nodes[path] = node
		}
	}
}

// joinPath appends a mapping key to a YAML path, matching the convention used
// by pkg/rules (jobs.build.steps[0].run).
func joinPath(parent, key string) string {
	if parent == "" {
		return key
	}
	return parent + "." + key
}

// nextLineAfter returns the first node line greater than line, or one past the
// end of the document.
func (l *locator) nextLineAfter(line int) int {
	idx := sort.SearchInts(l.nodeLines, line+1)
	if idx < len(l.nodeLines) {
		return l.nodeLines[idx]
	}
	return len(l.lines) + 1
}

// expressions returns the expression spans of the scalar at path, in order.
func (l *locator) expressions(path string) []sourceExpr {
	if l == nil {
		return nil
	}
	if cached, ok := l.expressionAt[path]; ok {
		return cached
	}
	node := l.nodes[path]
	if node == nil {
		return nil
	}
	spans := jobgraph.ExpressionSpans(node.Value)
	if len(spans) == 0 {
		return nil
	}

	startLine := node.Line
	if node.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		// Block scalar content starts on the line after the | or > indicator.
		startLine = node.Line + 1
	}
	endLine := l.nextLineAfter(node.Line) - 1
	if endLine > len(l.lines) {
		endLine = len(l.lines)
	}
	if startLine < 1 {
		startLine = 1
	}
	if endLine < startLine {
		endLine = startLine
	}
	region := strings.Join(l.lines[startLine-1:endLine], "\n")

	result := make([]sourceExpr, 0, len(spans))
	cursor := 0
	for _, span := range spans {
		text := node.Value[span[0]:span[1]]
		offset := strings.Index(region[cursor:], text)
		if offset >= 0 {
			offset += cursor
		} else {
			// Folded scalars can join lines inside an expression, so the
			// decoded text may not appear verbatim. Fall back to the next
			// ${{ ... }} pair in source order.
			beginRel := strings.Index(region[cursor:], "${{")
			if beginRel < 0 {
				continue
			}
			begin := cursor + beginRel
			closeRel := strings.Index(region[begin:], "}}")
			if closeRel < 0 {
				continue
			}
			offset = begin
			text = region[begin : begin+closeRel+2]
		}
		line, column := lineColumn(region, offset, startLine)
		result = append(result, sourceExpr{
			Text:      text,
			Line:      line,
			Column:    column,
			EndColumn: column + len(text) - 1,
		})
		cursor = offset + len(text)
	}
	l.expressionAt[path] = result
	return result
}

// A shell statement may be repeated across jobs. Resolve its position
// relative to this step's script, not the first matching command in the file.
func (l *locator) statement(path, text string, row int) sourceExpr {
	if l != nil {
		if node := l.nodes[path]; node != nil {
			line := node.Line + row - 1
			if node.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
				line++
			}
			if line > 0 && line <= len(l.lines) {
				if col := strings.Index(l.lines[line-1], text); col >= 0 {
					return sourceExpr{Text: text, Line: line, Column: col + 1, EndColumn: col + len(text)}
				}
			}
		}
	}
	return l.findText(text)
}

// findText locates text in the raw source, used when the YAML path is unknown.
func (l *locator) findText(text string) sourceExpr {
	if l == nil || text == "" {
		return sourceExpr{Text: text}
	}
	for i, line := range l.lines {
		if column := strings.Index(line, text); column >= 0 {
			return sourceExpr{
				Text:      text,
				Line:      i + 1,
				Column:    column + 1,
				EndColumn: column + len(text),
			}
		}
	}
	return sourceExpr{Text: text}
}

// lineColumn converts a byte offset in region (which starts at startLine) to a
// 1-based line and column.
func lineColumn(region string, offset, startLine int) (line, column int) {
	before := region[:offset]
	line = startLine + strings.Count(before, "\n")
	lastNewline := strings.LastIndexByte(before, '\n')
	column = offset - lastNewline
	return line, column
}
