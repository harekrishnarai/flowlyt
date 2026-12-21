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

package rules

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// locationIndex derives optional location details from a workflow's raw
// content. It only fills a field when the answer is unambiguous: a YAML path
// shared by several nodes on one line, or evidence that does not appear
// verbatim, is left empty rather than guessed.
type locationIndex struct {
	lines     []string
	yamlPaths map[int]string
	byPath    map[string]int
}

func newLocationIndex(content []byte) *locationIndex {
	if len(content) == 0 {
		return nil
	}
	paths, lines := buildYAMLPathIndex(content)
	return &locationIndex{
		lines:     strings.Split(string(content), "\n"),
		yamlPaths: paths,
		byPath:    lines,
	}
}

// enrich fills Column, EndColumn, and YAMLPath when they can be derived
// exactly. Existing values are never overwritten.
func (li *locationIndex) enrich(f *Finding) {
	if li == nil || f == nil {
		return
	}
	if f.LineNumber == 0 && f.YAMLPath != "" {
		f.LineNumber = li.byPath[f.YAMLPath]
	}
	if f.LineNumber <= 0 {
		return
	}
	if f.YAMLPath == "" {
		f.YAMLPath = li.yamlPaths[f.LineNumber]
	}
	if f.Column != 0 || f.LineNumber > len(li.lines) {
		return
	}

	needle := firstEvidenceLine(f.Evidence)
	if needle == "" {
		return
	}
	idx := strings.Index(li.lines[f.LineNumber-1], needle)
	if idx < 0 {
		return
	}
	f.Column = idx + 1
	if f.EndColumn == 0 {
		f.EndColumn = idx + len(needle) + 1
	}
}

// firstEvidenceLine returns the first non-empty line of evidence, which is the
// only part that can be located on a single source line.
func firstEvidenceLine(evidence string) string {
	for _, line := range strings.Split(evidence, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// buildYAMLPathIndex maps a source line to the most specific YAML path on it,
// e.g. "jobs.build.steps[0].run". Lines carrying several equally specific
// paths are omitted.
func buildYAMLPathIndex(content []byte) (map[int]string, map[string]int) {
	var doc yaml.Node
	if err := yaml.Unmarshal(content, &doc); err != nil {
		return nil, nil
	}

	// A line can have several candidates (sequence, key and value).
	// Retain only the longest path and whether it is tied.
	index := make(map[int]string)
	lines := make(map[string]int)
	ties := make(map[int]bool)
	add := func(line int, path string) {
		if line <= 0 || path == "" {
			return
		}
		// Multiple paths may share a line in flow-style YAML. Preserve
		// each reverse lookup, even when the forward mapping is ambiguous.
		if lines[path] == 0 {
			lines[path] = line
		}
		prev := index[line]
		if len(path) > len(prev) {
			index[line] = path
			delete(ties, line)
		} else if len(path) == len(prev) && path != prev {
			ties[line] = true
		}
	}

	var walk func(node *yaml.Node, path string)
	walk = func(node *yaml.Node, path string) {
		if node == nil {
			return
		}
		add(node.Line, path)
		switch node.Kind {
		case yaml.DocumentNode:
			for _, child := range node.Content {
				walk(child, path)
			}
		case yaml.MappingNode:
			for i := 0; i+1 < len(node.Content); i += 2 {
				key, value := node.Content[i], node.Content[i+1]
				child := joinYAMLPath(path, key.Value)
				add(key.Line, child)
				walk(value, child)
			}
		case yaml.SequenceNode:
			for i, child := range node.Content {
				walk(child, fmt.Sprintf("%s[%d]", path, i))
			}
		}
	}
	walk(&doc, "")

	for line := range ties {
		delete(index, line)
	}
	return index, lines
}

func joinYAMLPath(parent, key string) string {
	if parent == "" {
		return key
	}
	return parent + "." + key
}
