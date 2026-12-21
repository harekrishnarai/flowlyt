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
	"path/filepath"
	"strings"

	"github.com/fatih/color"

	"github.com/harekrishnarai/flowlyt/v2/pkg/rules"
	"github.com/harekrishnarai/flowlyt/v2/pkg/terminal"
)

// EnhancedFinding wraps a finding with additional formatting context
type EnhancedFinding struct {
	Finding   rules.Finding
	FileLines map[int]string // Line number -> content
	Number    int            // Overall finding number
}

// EnhancedFormatter provides modern, visually appealing output formatting
type EnhancedFormatter struct {
	findings []EnhancedFinding
}

// NewEnhancedFormatter creates a new enhanced formatter
func NewEnhancedFormatter() *EnhancedFormatter {
	return &EnhancedFormatter{
		findings: make([]EnhancedFinding, 0),
	}
}

// AddFinding adds a finding with file context
func (ef *EnhancedFormatter) AddFinding(finding rules.Finding, findingNumber int) {
	enhanced := EnhancedFinding{
		Finding:   finding,
		FileLines: loadFileLines(finding.FilePath, finding.LineNumber),
		Number:    findingNumber,
	}
	ef.findings = append(ef.findings, enhanced)
}

// loadFileLines loads file content around the issue
func loadFileLines(filePath string, lineNumber int) map[int]string {
	lines := make(map[int]string)

	if filePath == "" || lineNumber == 0 {
		return lines
	}

	// Try to read the file
	content, err := os.ReadFile(filePath)
	if err != nil {
		return lines
	}

	fileLines := strings.Split(string(content), "\n")

	// Calculate context range (3 lines before and after)
	startLine := lineNumber - 4
	endLine := lineNumber + 2

	if startLine < 1 {
		startLine = 1
	}
	if endLine > len(fileLines) {
		endLine = len(fileLines)
	}

	// Store lines (convert to 0-indexed for array access)
	for i := startLine; i <= endLine; i++ {
		if i > 0 && i <= len(fileLines) {
			lines[i] = fileLines[i-1]
		}
	}

	return lines
}

// FormatFinding returns a formatted string for a single finding
func (ef *EnhancedFormatter) FormatFinding(enhanced EnhancedFinding) string {
	var output strings.Builder

	// Styles
	failStyle := color.New(color.FgHiRed, color.Bold)
	highStyle := color.New(color.FgHiYellow, color.Bold)
	mediumStyle := color.New(color.FgYellow)
	lowStyle := color.New(color.FgBlue)
	infoStyle := color.New(color.FgBlue)
	pathStyle := color.New(color.FgCyan, color.Bold)
	lineNumStyle := color.New(color.FgMagenta)
	codeStyle := color.New(color.FgWhite)
	highlightStyle := color.New(color.FgHiRed, color.Bold)

	// Get appropriate style for severity
	severityStyle := infoStyle
	switch enhanced.Finding.Severity {
	case rules.Critical:
		severityStyle = failStyle
	case rules.High:
		severityStyle = highStyle
	case rules.Medium:
		severityStyle = mediumStyle
	case rules.Low:
		severityStyle = lowStyle
	}

	// Clean up file path to show repository-relative path instead of temp directory
	displayPath := cleanFilePath(enhanced.Finding.FilePath)

	// Header with severity badge
	output.WriteString("\n")
	severityStr := fmt.Sprintf("[%s]", strings.ToUpper(string(enhanced.Finding.Severity)))
	severityStyle.Fprint(&output, severityStr)
	output.WriteString(" ")
	pathStyle.Fprint(&output, displayPath)
	if enhanced.Finding.LineNumber > 0 {
		output.WriteString(":")
		lineNumStyle.Fprint(&output, fmt.Sprintf("%d", enhanced.Finding.LineNumber))
	}
	output.WriteString("\n")

	// Rule information
	output.WriteString("Rule: ")
	failStyle.Fprint(&output, enhanced.Finding.RuleID)
	output.WriteString("\n")

	// Direct link to repository (GitHub/GitLab)
	if enhanced.Finding.GitHubURL != "" {
		linkStyle := color.New(color.FgBlue, color.Underline)
		output.WriteString("🔗 ")
		linkStyle.Fprint(&output, enhanced.Finding.GitHubURL)
		output.WriteString("\n")
	} else if enhanced.Finding.GitLabURL != "" {
		linkStyle := color.New(color.FgBlue, color.Underline)
		output.WriteString("🔗 ")
		linkStyle.Fprint(&output, enhanced.Finding.GitLabURL)
		output.WriteString("\n")
	}

	// Code snippet if available
	if len(enhanced.FileLines) > 0 {
		output.WriteString("\n")
		ef.formatCodeSnippet(&output, enhanced, codeStyle, highlightStyle, lineNumStyle)
	}

	// Message/Description
	output.WriteString("\nMessage: ")
	output.WriteString(enhanced.Finding.Description)
	output.WriteString("\n")

	// Data flow information (for sensitive data flow rules)
	if strings.Contains(strings.ToUpper(enhanced.Finding.RuleID), "DATA_FLOW") ||
		strings.Contains(strings.ToUpper(enhanced.Finding.RuleID), "SENSITIVE") {
		output.WriteString("\n")
		ef.formatDataFlow(&output, enhanced)
	}

	// Remediation
	if enhanced.Finding.Remediation != "" {
		output.WriteString("\n💡 Remediation: ")
		output.WriteString(enhanced.Finding.Remediation)
		output.WriteString("\n")
	}

	return output.String()
}

// formatCodeSnippet formats the code context around the issue
func (ef *EnhancedFormatter) formatCodeSnippet(output *strings.Builder, enhanced EnhancedFinding, codeStyle, highlightStyle, lineNumStyle *color.Color) {
	lineNum := enhanced.Finding.LineNumber
	lines := enhanced.FileLines

	if len(lines) == 0 {
		return
	}

	// Find min and max line numbers
	minLine := lineNum
	maxLine := lineNum
	for lineNo := range lines {
		if lineNo < minLine {
			minLine = lineNo
		}
		if lineNo > maxLine {
			maxLine = lineNo
		}
	}

	output.WriteString("\n")

	// Print lines with context
	for i := minLine; i <= maxLine; i++ {
		content, exists := lines[i]
		if !exists {
			continue
		}

		// Line number with styling
		lineNumStyle.Fprintf(output, "%4d ", i)
		output.WriteString("│ ")

		// Content with highlighting for the problem line
		if i == lineNum {
			highlightStyle.Fprint(output, ">")
			highlightStyle.Fprint(output, " ")
			highlightStyle.Fprint(output, content)
			output.WriteString("\n")
			// Add arrow pointing to the issue on its own line
			output.WriteString("      ")
			highlightStyle.Fprint(output, "└─→ Potential Issue Here")
			output.WriteString("\n")
		} else {
			output.WriteString("  ")
			codeStyle.Fprint(output, content)
			output.WriteString("\n")
		}
	}
}

// formatDataFlow formats sensitive data flow information
func (ef *EnhancedFormatter) formatDataFlow(output *strings.Builder, enhanced EnhancedFinding) {
	output.WriteString("🔻 Data Flow Analysis:\n")

	// Parse evidence for data flow information
	evidence := enhanced.Finding.Evidence
	if evidence == "" {
		return
	}

	lines := strings.Split(evidence, "\n")

	// Extract source and sink information
	var sourceVar string
	var sinkVar string
	var dataFlowPath []string

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		// Parse source (environment variables, secrets, etc.)
		if (strings.Contains(strings.ToLower(line), "step_env") ||
			strings.Contains(strings.ToLower(line), "secret") ||
			strings.Contains(strings.ToLower(line), "env")) &&
			sourceVar == "" {
			sourceVar = extractVarName(line)
		}

		// Parse sink (action inputs, etc.)
		if (strings.Contains(strings.ToLower(line), "action_input") ||
			strings.Contains(strings.ToLower(line), "with")) &&
			sinkVar == "" {
			sinkVar = extractVarName(line)
		}

		dataFlowPath = append(dataFlowPath, line)
	}

	// Format the data flow
	if sourceVar != "" && sinkVar != "" {
		output.WriteString("   [Source] ")
		output.WriteString(sourceVar)
		output.WriteString("\n")
		output.WriteString("      │\n")
		output.WriteString("      ▼\n")
		output.WriteString("   [Sink]   ")
		output.WriteString(sinkVar)
		output.WriteString("\n")
	} else if len(dataFlowPath) > 0 {
		// Fallback to showing raw evidence if we couldn't parse it
		for _, path := range dataFlowPath {
			output.WriteString("   ")
			output.WriteString(path)
			output.WriteString("\n")
		}
	}
}

// extractVarName extracts a variable name from evidence text
func extractVarName(line string) string {
	// Clean up common patterns
	cleaners := []struct {
		pattern string
		repl    string
	}{
		{"step_env_", ""},
		{"action_input_", ""},
		{"${{ ", ""},
		{" }}", ""},
		{"secrets.", ""},
		{"env.", ""},
	}

	result := line
	for _, cleaner := range cleaners {
		result = strings.ReplaceAll(result, cleaner.pattern, cleaner.repl)
	}

	// Extract just the variable name part
	if idx := strings.Index(result, "("); idx != -1 {
		result = result[:idx]
	}
	if idx := strings.Index(result, ")"); idx != -1 {
		result = result[idx+1:]
	}

	return strings.TrimSpace(result)
}

// FormatAll returns a formatted string for all findings
func (ef *EnhancedFormatter) FormatAll() string {
	if len(ef.findings) == 0 {
		return ""
	}

	var output strings.Builder
	for _, enhanced := range ef.findings {
		output.WriteString(ef.FormatFinding(enhanced))
	}

	return output.String()
}

// PrintCompactFinding prints a compact version of a finding (original style but improved)
func (ef *EnhancedFormatter) PrintCompactFinding(finding rules.Finding, number int) string {
	var output strings.Builder

	// Styles
	severityStyle := color.New(color.FgBlue)
	switch finding.Severity {
	case rules.Critical:
		severityStyle = color.New(color.FgHiRed, color.Bold)
	case rules.High:
		severityStyle = color.New(color.FgHiYellow, color.Bold)
	case rules.Medium:
		severityStyle = color.New(color.FgYellow)
	case rules.Low:
		severityStyle = color.New(color.FgBlue)
	}

	infoStyle := color.New(color.FgBlue)
	pathStyle := color.New(color.FgCyan)
	ruleStyle := color.New(color.FgMagenta, color.Bold)

	output.WriteString("\n")
	severityStyle.Fprintf(&output, "[%s]", strings.ToUpper(string(finding.Severity)))
	output.WriteString(" ")
	ruleStyle.Fprintf(&output, "[%d] %s", number, finding.RuleName)
	output.WriteString(" (")
	ruleStyle.Fprint(&output, finding.RuleID)
	output.WriteString(")\n")

	if finding.FilePath != "" {
		infoStyle.Fprintf(&output, "  %-12s ", "📂 File:")
		pathStyle.Fprint(&output, finding.FilePath)
		if finding.LineNumber > 0 {
			output.WriteString(":")
			output.WriteString(fmt.Sprintf("%d", finding.LineNumber))
		}
		output.WriteString("\n")
	}

	if finding.JobName != "" {
		infoStyle.Fprintf(&output, "  %-12s ", "⚙️  Job:")
		output.WriteString(finding.JobName)
		output.WriteString("\n")
	}

	if finding.StepName != "" {
		infoStyle.Fprintf(&output, "  %-12s ", "📝 Step:")
		output.WriteString(finding.StepName)
		output.WriteString("\n")
	}

	infoStyle.Fprintf(&output, "  %-12s ", "📋 Message:")
	output.WriteString(finding.Description)
	output.WriteString("\n")

	return output.String()
}

// FormatBoxedFinding returns a visually boxed finding format
func (ef *EnhancedFormatter) FormatBoxedFinding(finding rules.Finding, number int) string {
	var output strings.Builder

	// Styles
	boxStyle := color.New(color.FgCyan, color.Bold)
	severityStyle := color.New(color.FgBlue)
	switch finding.Severity {
	case rules.Critical:
		severityStyle = color.New(color.FgHiRed, color.Bold)
	case rules.High:
		severityStyle = color.New(color.FgHiYellow, color.Bold)
	case rules.Medium:
		severityStyle = color.New(color.FgYellow, color.Bold)
	}

	// Top border
	output.WriteString("\n")
	boxStyle.Fprint(&output, "┌─")
	severityStyle.Fprintf(&output, " [%s]", strings.ToUpper(string(finding.Severity)))
	boxStyle.Fprint(&output, " ")
	output.WriteString(finding.RuleName)
	boxStyle.Fprint(&output, " ")

	// Calculate padding from the actual terminal width, measuring display
	// cells so emoji and CJK text do not overflow the box.
	width := terminal.Default().Width()
	if width < 20 {
		width = 80
	}
	content := fmt.Sprintf(" [%s] %s ", strings.ToUpper(string(finding.Severity)), finding.RuleName)
	padding := width - terminal.DisplayWidth(content) - 5
	if padding < 0 {
		padding = 0
	}

	boxStyle.Fprint(&output, strings.Repeat("─", padding))
	boxStyle.Fprint(&output, "┐\n")

	// Body
	boxStyle.Fprint(&output, "│")
	output.WriteString(fmt.Sprintf(" ID: %d  |  Rule: %s", number, finding.RuleID))
	boxStyle.Fprint(&output, "\n│\n")

	// File info
	boxStyle.Fprint(&output, "│")
	output.WriteString(" 📂 ")
	output.WriteString(filepath.Base(finding.FilePath))
	if finding.LineNumber > 0 {
		output.WriteString(fmt.Sprintf(":%d", finding.LineNumber))
	}
	boxStyle.Fprint(&output, "\n")

	if finding.JobName != "" {
		boxStyle.Fprint(&output, "│")
		output.WriteString(fmt.Sprintf("    └── Job: %s\n", finding.JobName))
	}

	if finding.StepName != "" {
		boxStyle.Fprint(&output, "│")
		output.WriteString(fmt.Sprintf("        └── Step: %q\n", finding.StepName))
	}

	// Description
	boxStyle.Fprint(&output, "│\n")
	boxStyle.Fprint(&output, "│")
	output.WriteString(fmt.Sprintf(" 💡 %s\n", finding.Description))

	// Bottom border
	boxStyle.Fprint(&output, "└")
	boxStyle.Fprint(&output, strings.Repeat("─", width-2))
	boxStyle.Fprint(&output, "┘\n")

	return output.String()
}

// CleanFilePath returns the repository-relative form of a finding's file path.
// It is the normalization shared by every report writer and by baseline
// fingerprints, so the same finding compares equal across outputs.
func CleanFilePath(filePath string) string {
	return cleanFilePath(filePath)
}

// cleanFilePath removes temporary directory paths and returns a clean repository-relative path
func cleanFilePath(filePath string) string {
	// Normalize path separators
	cleanPath := strings.ReplaceAll(filePath, "\\", "/")

	// Remove leading slash
	cleanPath = strings.TrimPrefix(cleanPath, "/")

	// Extract the repository-relative portion
	// Look for .github/workflows/ or .gitlab-ci.yml patterns
	if idx := strings.Index(cleanPath, ".github/workflows/"); idx != -1 {
		return cleanPath[idx:]
	}
	if idx := strings.Index(cleanPath, "/.github/workflows/"); idx != -1 {
		return cleanPath[idx+1:]
	}
	if strings.HasSuffix(cleanPath, ".gitlab-ci.yml") {
		return ".gitlab-ci.yml"
	}
	if strings.HasSuffix(cleanPath, ".gitlab-ci.yaml") {
		return ".gitlab-ci.yaml"
	}

	// If it contains a temp directory pattern, try to extract the meaningful part
	// Pattern: /tmp/flowlyt-workflows-*/path/to/file
	if strings.Contains(cleanPath, "/flowlyt-workflows-") {
		parts := strings.Split(cleanPath, "/")
		for i, part := range parts {
			if strings.HasPrefix(part, "flowlyt-workflows-") && i+1 < len(parts) {
				// Return everything after the temp dir
				return strings.Join(parts[i+1:], "/")
			}
		}
	}

	// If it contains tmp pattern, try to extract after tmp
	if strings.HasPrefix(cleanPath, "tmp/") {
		parts := strings.Split(cleanPath, "/")
		if len(parts) > 2 {
			// Skip tmp and the temp directory name
			return strings.Join(parts[2:], "/")
		}
	}

	// Return as-is if we can't clean it further
	return cleanPath
}
