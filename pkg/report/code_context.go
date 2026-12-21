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

package report

import (
	"fmt"
	"os"
	"strings"
)

// CodeLine represents a single line of code in a context snippet.
type CodeLine struct {
	Line      int    `json:"line"`
	Content   string `json:"content"`
	Highlight bool   `json:"highlight,omitempty"`
}

// CodeContext represents a snippet of code around a finding.
type CodeContext struct {
	LineNumber int        `json:"lineNumber"`
	StartLine  int        `json:"startLine"`
	EndLine    int        `json:"endLine"`
	Lines      []CodeLine `json:"lines"`
	Snippet    string     `json:"snippet"`
}

func (g *Generator) buildCodeContext(filePath string, lineNumber int) *CodeContext {
	if filePath == "" || lineNumber <= 0 {
		return nil
	}
	if g.sources == nil {
		g.sources = make(map[string][]string)
		// Snippets (including neighboring findings) must not reprint a
		// credential that was masked in the evidence. It can span lines.
		for _, f := range g.Result.Findings {
			switch f.RuleID {
			case "HARDCODED_SECRET", "HARDCODED_CONTAINER_CREDENTIALS", "MCP_SECRET_IN_ENV", "SERVICES_CREDENTIALS":
				g.sources[f.FilePath] = nil
			}
		}
	}
	lines, ok := g.sources[filePath]
	if !ok {
		if content, err := os.ReadFile(filePath); err == nil {
			lines = strings.Split(string(content), "\n")
		}
		g.sources[filePath] = lines
	}
	if lineNumber > len(lines) {
		return nil
	}
	minLine, maxLine := max(1, lineNumber-4), min(len(lines), lineNumber+2)
	orderedLines := make([]CodeLine, 0, maxLine-minLine+1)
	for i := minLine; i <= maxLine; i++ {
		orderedLines = append(orderedLines, CodeLine{
			Line: i, Content: lines[i-1], Highlight: i == lineNumber,
		})
	}
	snippet := formatSnippet(orderedLines)

	return &CodeContext{
		LineNumber: lineNumber,
		StartLine:  minLine,
		EndLine:    maxLine,
		Lines:      orderedLines,
		Snippet:    snippet,
	}
}

func formatSnippet(lines []CodeLine) string {
	if len(lines) == 0 {
		return ""
	}

	var builder strings.Builder
	for i, line := range lines {
		prefix := "  "
		if line.Highlight {
			prefix = "> "
		}
		fmt.Fprintf(&builder, "%s%4d | %s", prefix, line.Line, line.Content)
		if i < len(lines)-1 {
			builder.WriteString("\n")
		}
	}

	return builder.String()
}

func formatSnippetRaw(lines []CodeLine) string {
	if len(lines) == 0 {
		return ""
	}

	var builder strings.Builder
	for i, line := range lines {
		builder.WriteString(line.Content)
		if i < len(lines)-1 {
			builder.WriteString("\n")
		}
	}

	return builder.String()
}
