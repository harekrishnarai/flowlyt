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

// Package suppress filters findings that are silenced by inline comments in
// the scanned files.
//
// The accepted syntax is:
//
//	# flowlyt: ignore[RULE_ID]        suppress RULE_ID on this line or the next
//	# flowlyt: ignore-file[RULE_ID]   suppress RULE_ID in the whole file
//
// Several IDs may be comma-separated, and `ignore[all]` suppresses every rule.
package suppress

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/harekrishnarai/flowlyt/v2/pkg/rules"
)

// Sources maps a file path to its raw content. It lets callers that already
// hold the scanned bytes (a stdin workflow, an in-memory MCP request) share
// them without touching the filesystem.
type Sources map[string][]byte

// Options controls suppression behavior.
type Options struct {
	// Disabled turns suppression off, matching the CLI's --no-ignores flag.
	Disabled bool
}

// markerPattern matches a bracketed ignore directive inside a comment.
var markerPattern = regexp.MustCompile(`(?i)flowlyt:\s*(ignore-file|ignore)\s*\[([^\]]*)\]`)

// allRules is the normalized sentinel accepted by ignore[all].
const allRules = "ALL"

// directives holds the ignore markers parsed from one file.
type directives struct {
	fileWide map[string]struct{}
	lines    map[int]map[string]struct{}
}

// Apply drops findings silenced by inline ignore comments and returns the
// remaining findings together with the number suppressed.
//
// Source content is looked up in sources first and read from disk as a
// fallback, so findings for files that were scanned from a path work without
// the caller populating sources.
func Apply(findings []rules.Finding, sources Sources, opts Options) ([]rules.Finding, int) {
	if opts.Disabled || len(findings) == 0 {
		return findings, 0
	}

	kept := make([]rules.Finding, 0, len(findings))
	suppressed := 0
	cache := make(map[string]*directives)

	for _, finding := range findings {
		// Line 0 means the finding has no precise location; only a
		// file-wide marker can apply to it.
		line := finding.LineNumber
		if line < 0 {
			line = 0
		}

		d, ok := cache[finding.FilePath]
		if !ok {
			d = parse(contentFor(finding.FilePath, sources))
			cache[finding.FilePath] = d
		}
		if d.suppresses(finding.RuleID, line) {
			suppressed++
			continue
		}
		kept = append(kept, finding)
	}

	return kept, suppressed
}

// contentFor resolves a file's content from the in-memory sources or, failing
// that, from disk.
func contentFor(path string, sources Sources) []byte {
	if path == "" {
		return nil
	}

	candidates := []string{
		path,
		filepath.Clean(path),
		filepath.ToSlash(filepath.Clean(path)),
		filepath.FromSlash(path),
	}
	for _, candidate := range candidates {
		if content, ok := sources[candidate]; ok {
			return content
		}
	}

	for _, candidate := range candidates {
		info, err := os.Stat(candidate)
		if err != nil || info.IsDir() {
			continue
		}
		content, err := os.ReadFile(candidate)
		if err == nil {
			return content
		}
	}
	return nil
}

// parse extracts the ignore markers from a file's content.
func parse(content []byte) *directives {
	d := &directives{
		fileWide: make(map[string]struct{}),
		lines:    make(map[int]map[string]struct{}),
	}
	if len(content) == 0 {
		return d
	}

	for i, line := range strings.Split(string(content), "\n") {
		comment := commentText(line)
		if comment == "" {
			continue
		}
		for _, match := range markerPattern.FindAllStringSubmatch(comment, -1) {
			ids := parseIDs(match[2])
			if len(ids) == 0 {
				continue
			}
			if strings.EqualFold(match[1], "ignore-file") {
				addAll(d.fileWide, ids)
				continue
			}
			lineNo := i + 1
			set := d.lines[lineNo]
			if set == nil {
				set = make(map[string]struct{})
				d.lines[lineNo] = set
			}
			addAll(set, ids)
		}
	}
	return d
}

func addAll(set map[string]struct{}, ids []string) {
	for _, id := range ids {
		set[id] = struct{}{}
	}
}

// parseIDs normalizes a comma-separated ID list.
func parseIDs(raw string) []string {
	var ids []string
	for _, part := range strings.Split(raw, ",") {
		id := strings.ToUpper(strings.TrimSpace(part))
		if id == "" {
			continue
		}
		if strings.EqualFold(id, allRules) {
			id = allRules
		}
		ids = append(ids, id)
	}
	return ids
}

// commentText returns the comment portion of a line, or "" when the line has
// no comment. A '#' only starts a comment at the start of a line or after
// whitespace, and not inside a quoted string, so markers embedded in YAML or
// shell strings are not mistaken for directives.
func commentText(line string) string {
	var inSingle, inDouble bool
	for i := range len(line) {
		switch line[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if inSingle || inDouble {
				continue
			}
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
				return line[i:]
			}
		}
	}
	return ""
}

// suppresses reports whether ruleID is ignored for the given line.
func (d *directives) suppresses(ruleID string, line int) bool {
	if d == nil {
		return false
	}
	if matches(d.fileWide, ruleID) {
		return true
	}
	if line <= 0 {
		return false
	}
	if matches(d.lines[line], ruleID) {
		return true
	}
	return matches(d.lines[line-1], ruleID)
}

func matches(set map[string]struct{}, ruleID string) bool {
	if len(set) == 0 {
		return false
	}
	if _, ok := set[allRules]; ok {
		return true
	}
	_, ok := set[strings.ToUpper(strings.TrimSpace(ruleID))]
	return ok
}
