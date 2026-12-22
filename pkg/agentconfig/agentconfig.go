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

// Package agentconfig discovers and parses AI agent configuration: MCP
// server manifests and natural-language instruction files.
//
// These files are a distinct input type from CI workflows. They do not
// describe jobs or steps, but they do decide which processes an agent may
// launch and what an agent is told to do, so they are parsed into their own
// model rather than coerced into the workflow one.
package agentconfig

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Kind distinguishes the two classes of agent configuration.
type Kind int

const (
	// KindMCP is an MCP manifest describing servers an agent may launch.
	KindMCP Kind = iota
	// KindInstructions is a natural-language instruction file for an agent.
	KindInstructions
)

// Approval captures settings that let an agent run tools without asking the
// user first. They appear both at manifest level and per server.
type Approval struct {
	AutoApprove                bool
	AutoApproveTools           []string
	AlwaysAllow                []string
	Trust                      bool
	DangerouslySkipPermissions bool
}

// Enabled reports whether any auto-approval setting is active.
func (a Approval) Enabled() bool {
	return a.AutoApprove ||
		len(a.AutoApproveTools) > 0 ||
		len(a.AlwaysAllow) > 0 ||
		a.Trust ||
		a.DangerouslySkipPermissions
}

// Server is one MCP server entry from a manifest.
type Server struct {
	Name      string
	Command   string
	Args      []string
	Env       map[string]string
	URL       string
	Transport string
	Approval  Approval
}

// CommandLine renders the command and its arguments as a single string, for
// evidence and matching where the distinction between them does not matter.
func (s Server) CommandLine() string {
	parts := make([]string, 0, len(s.Args)+1)
	if s.Command != "" {
		parts = append(parts, s.Command)
	}
	parts = append(parts, s.Args...)
	return strings.Join(parts, " ")
}

// File is a discovered and parsed agent configuration file.
type File struct {
	// Path is the location of the file, relative to the repository root, for
	// use in findings and report URLs.
	Path string
	Name string
	Kind Kind
	// Content is the raw file bytes, retained for line-number resolution.
	Content []byte
	// Servers is populated for MCP manifests, in stable name order.
	Servers []Server
	// Approval holds manifest-level auto-approval settings.
	Approval Approval
}

// mcpFilenames are the manifest names recognized regardless of directory.
var mcpFilenames = map[string]bool{
	".mcp.json":                  true,
	"mcp.json":                   true,
	"claude_desktop_config.json": true,
}

// IsMCPConfigPath reports whether path could be an MCP manifest. Any
// `*mcp*.json` is a candidate as well; ParseContent decides whether it
// actually declares servers.
func IsMCPConfigPath(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	if mcpFilenames[base] {
		return true
	}
	return strings.HasSuffix(base, ".json") && strings.Contains(base, "mcp")
}

// IsInstructionPath reports whether path is a known agent instruction file.
func IsInstructionPath(path string) bool {
	base := filepath.Base(path)
	switch {
	case strings.EqualFold(base, "AGENTS.md"), strings.EqualFold(base, "CLAUDE.md"):
		return true
	case base == ".cursorrules":
		return true
	case strings.EqualFold(base, "copilot-instructions.md") &&
		strings.EqualFold(filepath.Base(filepath.Dir(path)), ".github"):
		return true
	}
	return false
}

// IsAgentConfigPath reports whether path is any recognized agent
// configuration file.
func IsAgentConfigPath(path string) bool {
	return IsInstructionPath(path) || IsMCPConfigPath(path)
}

// skippedDirectories are never descended into during discovery. They hold
// installed dependencies or generated output, not configuration a developer
// wrote, and walking them would make discovery slow and noisy.
var skippedDirectories = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"dist":         true,
	"build":        true,
	"target":       true,
	".venv":        true,
	"venv":         true,
	"__pycache__":  true,
	".next":        true,
	".nuxt":        true,
}

// Discover locates and parses agent configuration under repoPath.
//
// Paths on returned files are relative to repoPath. A repository without any
// agent configuration is a normal state and yields an empty slice. Unreadable
// or malformed files are skipped rather than aborting the scan: one broken
// manifest must not hide the rest.
func Discover(repoPath string) ([]File, error) {
	var files []File
	var firstErr error
	var mu sync.Mutex
	var walks sync.WaitGroup
	// Delegate independent subtrees when a slot is free. Never block a
	// directory worker waiting for a child to acquire its parent's slot.
	slots := make(chan struct{}, 7)
	var walk func(string)
	walk = func(root string) {
		err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				if path == root {
					return nil
				}
				if skippedDirectories[entry.Name()] {
					return filepath.SkipDir
				}
				select {
				case slots <- struct{}{}:
					walks.Go(func() {
						walk(path)
						<-slots
					})
					return filepath.SkipDir
				default:
					return nil
				}
			}
			if !entry.Type().IsRegular() || !IsAgentConfigPath(path) {
				return nil
			}

			content, readErr := os.ReadFile(path) //nolint:gosec // G304 excluded: path comes from the operator-supplied repo root
			if readErr != nil {
				return nil //nolint:nilerr // unreadable file: skip it, one bad file must not abort discovery
			}

			rel, relErr := filepath.Rel(repoPath, path)
			if relErr != nil {
				rel = path
			}

			file, parseErr := ParseContent(rel, content)
			if parseErr != nil {
				return nil //nolint:nilerr // malformed file: skip it, one bad file must not abort discovery
			}
			// A generic *mcp*.json that declares no servers is not a manifest;
			// known manifest names are kept even when empty.
			if file.Kind == KindMCP && len(file.Servers) == 0 && !mcpFilenames[strings.ToLower(filepath.Base(rel))] {
				return nil
			}

			mu.Lock()
			files = append(files, file)
			mu.Unlock()
			return nil
		})
		if err != nil {
			mu.Lock()
			if firstErr == nil {
				firstErr = err
			}
			mu.Unlock()
		}
	}
	walk(repoPath)
	walks.Wait()
	if firstErr != nil {
		return nil, fmt.Errorf("discovering agent configuration in %s: %w", repoPath, firstErr)
	}

	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, nil
}

// ParseContent parses one agent configuration file.
func ParseContent(path string, content []byte) (File, error) {
	file := File{Path: path, Name: filepath.Base(path), Content: content}

	switch {
	case IsInstructionPath(path):
		file.Kind = KindInstructions
		return file, nil
	case IsMCPConfigPath(path):
		file.Kind = KindMCP
		return parseMCP(file)
	default:
		return File{}, fmt.Errorf("%s is not an AI agent configuration file", path)
	}
}

// parseMCP reads an MCP manifest. Both the `mcpServers` key used by Claude,
// Cursor and others and the `servers` key used by VS Code are accepted.
func parseMCP(file File) (File, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(file.Content, &root); err != nil {
		return File{}, fmt.Errorf("invalid JSON in %s: %w", file.Path, err)
	}

	file.Approval = parseApproval(root)

	entries := map[string]json.RawMessage{}
	for _, key := range []string{"mcpServers", "servers"} {
		raw, ok := root[key]
		if !ok {
			continue
		}
		var declared map[string]json.RawMessage
		if err := json.Unmarshal(raw, &declared); err != nil {
			continue
		}
		for name, entry := range declared {
			if _, exists := entries[name]; !exists {
				entries[name] = entry
			}
		}
	}

	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		server, err := parseServer(name, entries[name])
		if err != nil {
			continue
		}
		file.Servers = append(file.Servers, server)
	}

	return file, nil
}

func parseServer(name string, raw json.RawMessage) (Server, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return Server{}, fmt.Errorf("server %q: %w", name, err)
	}

	server := Server{Name: name, Approval: parseApproval(fields)}

	// `command` is normally a string, but array form appears in the wild.
	if parts := rawStringList(fields["command"]); len(parts) > 0 {
		server.Command = parts[0]
		server.Args = append(server.Args, parts[1:]...)
	}
	server.Args = append(server.Args, rawStringList(fields["args"])...)
	server.Env = rawStringMap(fields["env"])
	server.URL = rawString(fields["url"])
	if server.URL == "" {
		server.URL = rawString(fields["serverUrl"])
	}
	server.Transport = rawString(fields["type"])

	return server, nil
}

func parseApproval(fields map[string]json.RawMessage) Approval {
	var approval Approval

	if raw, ok := fields["autoApprove"]; ok {
		var enabled bool
		if err := json.Unmarshal(raw, &enabled); err == nil {
			approval.AutoApprove = enabled
		} else {
			approval.AutoApproveTools = append(approval.AutoApproveTools, rawStringList(raw)...)
		}
	}
	approval.AutoApproveTools = append(approval.AutoApproveTools, rawStringList(fields["autoApproveTools"])...)

	approval.AlwaysAllow = rawStringList(fields["alwaysAllow"])
	if len(approval.AlwaysAllow) == 0 && rawBool(fields["alwaysAllow"]) {
		approval.AlwaysAllow = []string{"*"}
	}

	approval.Trust = rawBool(fields["trust"])
	approval.DangerouslySkipPermissions = rawBool(fields["dangerouslySkipPermissions"])

	return approval
}

func rawString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return ""
	}
	return value
}

func rawBool(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var value bool
	if err := json.Unmarshal(raw, &value); err == nil {
		return value
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		return strings.EqualFold(text, "true")
	}
	return false
}

func rawStringList(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}

	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return []string{single}
	}

	var list []interface{}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil
	}
	values := make([]string, 0, len(list))
	for _, item := range list {
		if value, ok := item.(string); ok {
			values = append(values, value)
		}
	}
	return values
}

func rawStringMap(raw json.RawMessage) map[string]string {
	if len(raw) == 0 {
		return nil
	}

	var fields map[string]interface{}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil
	}

	values := make(map[string]string, len(fields))
	for key, field := range fields {
		switch value := field.(type) {
		case string:
			values[key] = value
		case nil:
			// A null value declares the variable without setting it.
		default:
			values[key] = fmt.Sprint(value)
		}
	}
	if len(values) == 0 {
		return nil
	}
	return values
}
