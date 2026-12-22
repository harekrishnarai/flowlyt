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
	"bytes"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/harekrishnarai/flowlyt/v2/pkg/terminal"
)

// mcpServerName is the key Flowlyt owns in every client configuration.
const mcpServerName = "flowlyt"

// codexSection matches a TOML table header for the Flowlyt MCP server,
// including quoted and spaced variants.
var codexSection = regexp.MustCompile(`(?m)^\s*\[\s*mcp_servers\s*\.\s*(?:"flowlyt"|flowlyt)\s*\]\s*(?:#.*)?$`)

// fileChange describes what happened to one configuration file.
type fileChange struct {
	Path    string
	Changed bool
	Created bool
	Diff    string
}

// configureMCP merges the Flowlyt stdio server into every selected client's
// configuration. Unrelated keys are preserved and modified files are backed up.
func configureMCP(t *terminal.Terminal, env environment, clients []Client, exe string, dryRun bool) error {
	if len(clients) == 0 {
		t.Info("MCP configuration skipped: no supported client detected.")
		return nil
	}

	var errs []error
	for _, c := range clients {
		path := env.mcpConfigPath(c)
		var (
			change fileChange
			err    error
		)
		switch c {
		case ClientCodex:
			change, err = applyCodexConfig(path, exe, dryRun)
		case ClientOpenCode, ClientClaudeCode, ClientClaudeDesktop:
			change, err = applyJSONConfig(path, func(root map[string]any) error {
				return mergeJSONServer(c, root, exe)
			}, dryRun)
		default:
			err = fmt.Errorf("unsupported client %q", c)
		}

		if err != nil {
			t.ErrorMsg(fmt.Sprintf("MCP configuration (%s)", c.Label()))
			t.Errorf("  Config at: %s\n", path)
			t.Errorf("  %v\n", err)
			errs = append(errs, fmt.Errorf("%s: %w", c, err))
			continue
		}

		t.Success(fmt.Sprintf("MCP configuration (%s)", c.Label()))
		t.Printf("  Config at: %s\n", path)
		switch {
		case !change.Changed:
			t.Printf("  Already configured.\n")
		case dryRun:
			t.Printf("  Would update%s.\n", createdNote(change))
			printDiff(t, change.Diff)
			t.Printf("  Restart your %s session after applying.\n", c.Label())
		default:
			t.Printf("  Updated%s.\n", createdNote(change))
			if !change.Created {
				t.Printf("  Backup: %s\n", path+backupSuffix)
			}
			t.Printf("  Restart your %s session to use the Flowlyt MCP server.\n", c.Label())
		}
	}
	return stderrors.Join(errs...)
}

// createdNote distinguishes a newly created config from an updated one.
func createdNote(change fileChange) string {
	if change.Created {
		return " (new file)"
	}
	return ""
}

// printDiff indents and colors a unified diff.
func printDiff(t *terminal.Terminal, diff string) {
	if diff == "" {
		return
	}
	add := terminal.NewStyle().WithForeground(terminal.ColorSuccess)
	remove := terminal.NewStyle().WithForeground(terminal.ColorError)
	meta := terminal.NewStyle().WithForeground(terminal.ColorBrightBlack)
	for _, line := range strings.Split(strings.TrimSuffix(diff, "\n"), "\n") {
		style := meta
		switch {
		case strings.HasPrefix(line, "+"):
			style = add
		case strings.HasPrefix(line, "-"):
			style = remove
		}
		t.PrintlnStyled("  "+line, style)
	}
}

// mcpSectionKey names the JSON object that holds a client's MCP servers.
func mcpSectionKey(c Client) (string, error) {
	switch c {
	case ClientOpenCode:
		return "mcp", nil
	case ClientClaudeCode, ClientClaudeDesktop:
		return "mcpServers", nil
	default:
		return "", fmt.Errorf("unsupported client %q", c)
	}
}

// mergeJSONServer adds Flowlyt to a client's JSON document using the schema
// that client expects.
func mergeJSONServer(c Client, root map[string]any, exe string) error {
	key, err := mcpSectionKey(c)
	if err != nil {
		return err
	}
	section, err := objectAt(root, key)
	if err != nil {
		return err
	}
	switch c {
	case ClientOpenCode:
		section[mcpServerName] = map[string]any{
			"type":    "local",
			"command": []any{exe, "mcp"},
			"enabled": true,
		}
	case ClientClaudeCode, ClientClaudeDesktop:
		section[mcpServerName] = map[string]any{
			"command": exe,
			"args":    []any{"mcp"},
		}
	default:
		return fmt.Errorf("unsupported client %q", c)
	}
	return nil
}

// objectAt returns root[key] as an object, creating it when absent and
// refusing to replace a value of another type.
func objectAt(root map[string]any, key string) (map[string]any, error) {
	value, ok := root[key]
	if !ok {
		object := map[string]any{}
		root[key] = object
		return object, nil
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%q must be a JSON object, found %s", key, jsonType(value))
	}
	return object, nil
}

// jsonType names a decoded JSON value for error messages.
func jsonType(value any) string {
	switch value.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return fmt.Sprintf("%T", value)
	}
}

// applyJSONConfig reads, merges and rewrites a JSON configuration file.
// Malformed input is refused instead of overwritten, and a dry run only
// renders the planned diff.
func applyJSONConfig(path string, merge func(map[string]any) error, dryRun bool) (fileChange, error) {
	original, err := os.ReadFile(path)
	existed := err == nil
	if err != nil && !stderrors.Is(err, os.ErrNotExist) {
		return fileChange{}, err
	}

	root := map[string]any{}
	if len(bytes.TrimSpace(original)) > 0 {
		var document any
		if err := json.Unmarshal(original, &document); err != nil {
			return fileChange{}, fmt.Errorf("refusing to modify %s: invalid JSON: %w", path, err)
		}
		object, ok := document.(map[string]any)
		if !ok {
			return fileChange{}, fmt.Errorf("refusing to modify %s: top-level JSON value must be an object, found %s", path, jsonType(document))
		}
		root = object
	}

	before, err := json.Marshal(root)
	if err != nil {
		return fileChange{}, err
	}
	if err := merge(root); err != nil {
		return fileChange{}, fmt.Errorf("refusing to modify %s: %w", path, err)
	}
	after, err := json.Marshal(root)
	if err != nil {
		return fileChange{}, err
	}
	if bytes.Equal(before, after) {
		return fileChange{Path: path, Changed: false, Created: !existed}, nil
	}

	updated, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return fileChange{}, err
	}
	updated = append(updated, '\n')
	change := fileChange{
		Path:    path,
		Changed: true,
		Created: !existed,
		Diff:    UnifiedDiff(path, string(original), string(updated)),
	}
	if dryRun {
		return change, nil
	}

	if existed {
		if err := backupFile(path, original); err != nil {
			return fileChange{}, fmt.Errorf("backup %s: %w", path, err)
		}
	}
	if err := writeFileAtomic(path, updated, fileMode(path, 0o600)); err != nil {
		return fileChange{}, err
	}
	return change, nil
}

// applyCodexConfig appends a [mcp_servers.flowlyt] table to Codex's TOML
// config. An existing Flowlyt section is left untouched, as are all other
// tables and keys.
func applyCodexConfig(path, exe string, dryRun bool) (fileChange, error) {
	original, err := os.ReadFile(path)
	existed := err == nil
	if err != nil && !stderrors.Is(err, os.ErrNotExist) {
		return fileChange{}, err
	}
	text := string(original)
	if hasCodexServer(text) {
		return fileChange{Path: path, Changed: false, Created: !existed}, nil
	}

	var updated strings.Builder
	updated.WriteString(text)
	switch {
	case text == "":
	case strings.HasSuffix(text, "\n\n"):
	case strings.HasSuffix(text, "\n"):
		updated.WriteByte('\n')
	default:
		updated.WriteString("\n\n")
	}
	fmt.Fprintf(&updated, "[mcp_servers.%s]\ncommand = %s\nargs = [\"mcp\"]\n", mcpServerName, tomlString(exe))
	newText := updated.String()

	change := fileChange{
		Path:    path,
		Changed: true,
		Created: !existed,
		Diff:    UnifiedDiff(path, text, newText),
	}
	if dryRun {
		return change, nil
	}
	if existed {
		if err := backupFile(path, original); err != nil {
			return fileChange{}, fmt.Errorf("backup %s: %w", path, err)
		}
	}
	if err := writeFileAtomic(path, []byte(newText), fileMode(path, 0o600)); err != nil {
		return fileChange{}, err
	}
	return change, nil
}

// hasCodexServer reports whether Codex already configures the Flowlyt MCP
// server, whether as a table, an inline table or a dotted key.
func hasCodexServer(text string) bool {
	if codexSection.MatchString(text) {
		return true
	}
	inServersTable := false
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(stripTOMLComment(line))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			inServersTable = strings.TrimSpace(line) == "[mcp_servers]"
			continue
		}
		// Inline tables and exotic layouts: if one line mentions both the
		// table and the server it is safer to leave the file alone than to
		// append a duplicate TOML table.
		if strings.Contains(line, "mcp_servers") && strings.Contains(line, mcpServerName) {
			return true
		}
		key, _, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		key = strings.TrimSpace(key)
		if key == "mcp_servers."+mcpServerName || (inServersTable && key == mcpServerName) {
			return true
		}
	}
	return false
}

// stripTOMLComment removes a trailing # comment, ignoring # inside strings.
func stripTOMLComment(line string) string {
	var quote byte
	for i := 0; i < len(line); i++ {
		switch ch := line[i]; {
		case quote != 0:
			if ch == '\\' && quote == '"' {
				i++
			} else if ch == quote {
				quote = 0
			}
		case ch == '"' || ch == '\'':
			quote = ch
		case ch == '#':
			return line[:i]
		}
	}
	return line
}

// tomlString quotes a TOML basic string, escaping only what TOML defines.
func tomlString(value string) string {
	var out strings.Builder
	out.WriteByte('"')
	for _, r := range value {
		switch r {
		case '\\':
			out.WriteString(`\\`)
		case '"':
			out.WriteString(`\"`)
		case '\n':
			out.WriteString(`\n`)
		case '\r':
			out.WriteString(`\r`)
		case '\t':
			out.WriteString(`\t`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&out, `\u%04X`, r)
			} else {
				out.WriteRune(r)
			}
		}
	}
	out.WriteByte('"')
	return out.String()
}
