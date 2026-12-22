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
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/harekrishnarai/flowlyt/v2/skills"
)

// testHome redirects $HOME and clears the config override for one test.
func testHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(EnvConfigDir, "")
	return home
}

// runSetup executes Run with buffered output and returns both streams.
func runSetup(t *testing.T, opts Options) (string, string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	opts.Out = &out
	opts.Err = &errOut
	opts.Version = "2.3.1"
	opts.Commit = "5b2b49d"
	err := Run(context.Background(), opts)
	return out.String(), errOut.String(), err
}

func TestSkillInstallIsIdempotent(t *testing.T) {
	home := testHome(t)
	path := filepath.Join(home, ".agents", "skills", "flowlyt", "SKILL.md")

	out, errOut, err := runSetup(t, Options{Skill: true})
	if err != nil {
		t.Fatalf("first run: %v\n%s", err, errOut)
	}
	if !strings.Contains(out, "Installed to: "+path) {
		t.Errorf("first run did not report the install:\n%s", out)
	}
	installed, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(installed, skills.Flowlyt) {
		t.Error("installed skill differs from the embedded SKILL.md")
	}

	out, errOut, err = runSetup(t, Options{Skill: true})
	if err != nil {
		t.Fatalf("second run: %v\n%s", err, errOut)
	}
	if !strings.Contains(out, "Unchanged: "+path) {
		t.Errorf("second run should report no changes:\n%s", out)
	}
}

func TestClaudeCodeSkillLinksToSharedFile(t *testing.T) {
	home := testHome(t)
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(home, ".agents", "skills", "flowlyt", "SKILL.md")
	link := filepath.Join(home, ".claude", "skills", "flowlyt", "SKILL.md")

	out, errOut, err := runSetup(t, Options{Skill: true, Clients: []string{"claude-code"}})
	if err != nil {
		t.Fatalf("run: %v\n%s", err, errOut)
	}

	target, err := os.Readlink(link)
	switch {
	case err == nil:
		if target != shared {
			t.Errorf("link target = %q, want %q", target, shared)
		}
		if !strings.Contains(out, "Linked to: "+shared) {
			t.Errorf("missing link status:\n%s", out)
		}
	case os.IsNotExist(err):
		t.Fatalf("Claude Code skill was not created:\n%s", out)
	default:
		// Symlinks unavailable: the file must exist as a copy instead.
		data, readErr := os.ReadFile(link)
		if readErr != nil || !bytes.Equal(data, skills.Flowlyt) {
			t.Fatalf("Claude Code skill is neither a link nor a copy: %v", err)
		}
	}

	out, errOut, err = runSetup(t, Options{Skill: true, Clients: []string{"claude-code"}})
	if err != nil {
		t.Fatalf("second run: %v\n%s", err, errOut)
	}
	if !strings.Contains(out, "Unchanged: "+link) {
		t.Errorf("second run should report no changes:\n%s", out)
	}
}

func TestClientDetection(t *testing.T) {
	home := testHome(t)
	env, err := loadEnvironment("darwin")
	if err != nil {
		t.Fatal(err)
	}
	if clients, err := selectClients(nil, env); err != nil || len(clients) != 0 {
		t.Fatalf("empty home: clients=%v err=%v", clients, err)
	}

	for _, dir := range []string{
		filepath.Join(home, ".codex"),
		filepath.Join(home, ".config", "opencode"),
		filepath.Join(home, ".claude"),
		filepath.Join(home, "Library", "Application Support", "Claude"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	clients, err := selectClients(nil, env)
	if err != nil {
		t.Fatal(err)
	}
	want := []Client{ClientCodex, ClientOpenCode, ClientClaudeCode, ClientClaudeDesktop}
	if len(clients) != len(want) {
		t.Fatalf("detected %v, want %v", clients, want)
	}
	for i := range want {
		if clients[i] != want[i] {
			t.Fatalf("detected %v, want %v", clients, want)
		}
	}
}

func TestConfigDirOverride(t *testing.T) {
	testHome(t)
	override := t.TempDir()
	t.Setenv(EnvConfigDir, override)

	env, err := loadEnvironment("darwin")
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(override, "opencode", "opencode.json")
	if got := env.mcpConfigPath(ClientOpenCode); got != want {
		t.Errorf("opencode config = %q, want %q", got, want)
	}
}

func TestParseClients(t *testing.T) {
	got, err := parseClients([]string{"codex,opencode", "codex", "claude-code"})
	if err != nil {
		t.Fatal(err)
	}
	want := []Client{ClientCodex, ClientOpenCode, ClientClaudeCode}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}

	if _, err := parseClients([]string{"vim"}); err == nil || !strings.Contains(err.Error(), "unknown client") {
		t.Errorf("unknown client error = %v", err)
	}
}

func TestJSONMergePreservesKeysAndBacksUpOnce(t *testing.T) {
	home := testHome(t)
	path := filepath.Join(home, ".config", "opencode", "opencode.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	original := `{"theme":"dark","mcp":{"other":{"type":"local","command":["other"]}}}`
	if err := os.WriteFile(path, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}

	opts := Options{MCP: true, Clients: []string{"opencode"}, Executable: "/opt/flowlyt"}
	out, errOut, err := runSetup(t, opts)
	if err != nil {
		t.Fatalf("run: %v\n%s", err, errOut)
	}
	if !strings.Contains(out, "Config at: "+path) {
		t.Errorf("missing config path:\n%s", out)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["theme"] != "dark" {
		t.Errorf("unrelated key lost: %v", doc["theme"])
	}
	mcp, ok := doc["mcp"].(map[string]any)
	if !ok {
		t.Fatalf("mcp section = %T", doc["mcp"])
	}
	if _, ok := mcp["other"]; !ok {
		t.Error("existing MCP server was removed")
	}
	flowlyt, ok := mcp["flowlyt"].(map[string]any)
	if !ok {
		t.Fatalf("flowlyt entry = %T", mcp["flowlyt"])
	}
	if flowlyt["type"] != "local" || flowlyt["enabled"] != true {
		t.Errorf("flowlyt entry = %v", flowlyt)
	}
	command, ok := flowlyt["command"].([]any)
	if !ok || len(command) != 2 || command[0] != "/opt/flowlyt" || command[1] != "mcp" {
		t.Errorf("flowlyt command = %v", flowlyt["command"])
	}
	if !strings.Contains(string(data), "\n  \"theme\"") {
		t.Errorf("config was not written with MarshalIndent:\n%s", data)
	}

	backup, err := os.ReadFile(path + backupSuffix)
	if err != nil {
		t.Fatal(err)
	}
	if string(backup) != original {
		t.Errorf("backup = %q, want original %q", backup, original)
	}

	// A later external edit followed by another setup run must not rotate the
	// backup: it always holds the pre-Flowlyt content.
	if err := os.WriteFile(path, []byte(`{"theme":"light","mcp":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, errOut, err := runSetup(t, opts); err != nil {
		t.Fatalf("third run: %v\n%s", err, errOut)
	}
	backup, err = os.ReadFile(path + backupSuffix)
	if err != nil {
		t.Fatal(err)
	}
	if string(backup) != original {
		t.Errorf("backup was rotated: %q", backup)
	}

	out, _, err = runSetup(t, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Already configured.") {
		t.Errorf("repeat run should report no changes:\n%s", out)
	}
}

func TestJSONMergeRejectsMalformed(t *testing.T) {
	for name, content := range map[string]string{
		"invalid":   `{"theme":`,
		"notObject": `["flowlyt"]`,
	} {
		t.Run(name, func(t *testing.T) {
			home := testHome(t)
			path := filepath.Join(home, ".config", "opencode", "opencode.json")
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}

			_, errOut, err := runSetup(t, Options{MCP: true, Clients: []string{"opencode"}, Executable: "/opt/flowlyt"})
			if err == nil {
				t.Fatalf("expected an error for %s", content)
			}
			if !strings.Contains(err.Error(), "refusing to modify") || !strings.Contains(err.Error(), path) {
				t.Errorf("error = %v", err)
			}
			if !strings.Contains(errOut, "MCP configuration (OpenCode)") {
				t.Errorf("missing failure status:\n%s", errOut)
			}

			data, readErr := os.ReadFile(path)
			if readErr != nil || string(data) != content {
				t.Errorf("malformed config was modified: %q", data)
			}
			if exists(path + backupSuffix) {
				t.Error("malformed config was backed up")
			}
		})
	}
}

func TestDryRunWritesNothing(t *testing.T) {
	home := testHome(t)
	path := filepath.Join(home, ".config", "opencode", "opencode.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	original := `{"theme":"dark"}`
	if err := os.WriteFile(path, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}

	out, errOut, err := runSetup(t, Options{MCP: true, Clients: []string{"opencode"}, Executable: "/opt/flowlyt", DryRun: true})
	if err != nil {
		t.Fatalf("run: %v\n%s", err, errOut)
	}
	for _, want := range []string{"Would update", "--- " + path, "+++ " + path + " (planned)", "+"} {
		if !strings.Contains(out, want) {
			t.Errorf("dry run missing %q:\n%s", want, out)
		}
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != original {
		t.Errorf("dry run modified the config: %q", data)
	}
	if exists(path + backupSuffix) {
		t.Error("dry run created a backup")
	}
}

func TestCodexTOMLAppendIsIdempotent(t *testing.T) {
	home := testHome(t)
	path := filepath.Join(home, ".codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	original := "[mcp_servers.other]\ncommand = \"other\"\n"
	if err := os.WriteFile(path, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}

	opts := Options{MCP: true, Clients: []string{"codex"}, Executable: "/opt/flowlyt"}
	if _, errOut, err := runSetup(t, opts); err != nil {
		t.Fatalf("run: %v\n%s", err, errOut)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		"[mcp_servers.other]",
		`command = "other"`,
		"[mcp_servers.flowlyt]",
		`command = "/opt/flowlyt"`,
		`args = ["mcp"]`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("config missing %q:\n%s", want, text)
		}
	}
	if strings.Count(text, "[mcp_servers.flowlyt]") != 1 {
		t.Errorf("duplicate flowlyt section:\n%s", text)
	}

	out, errOut, err := runSetup(t, opts)
	if err != nil {
		t.Fatalf("second run: %v\n%s", err, errOut)
	}
	if !strings.Contains(out, "Already configured.") {
		t.Errorf("second run should report no changes:\n%s", out)
	}
	again, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != text {
		t.Errorf("second run changed the config:\n%s", again)
	}

	backup, err := os.ReadFile(path + backupSuffix)
	if err != nil {
		t.Fatal(err)
	}
	if string(backup) != original {
		t.Errorf("backup = %q, want %q", backup, original)
	}
}

func TestCodexTOMLLeavesExistingFlowlytEntry(t *testing.T) {
	home := testHome(t)
	path := filepath.Join(home, ".codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	original := "[mcp_servers.flowlyt]\ncommand = \"/custom/flowlyt\"\nargs = [\"mcp\", \"--verbose\"]\n"
	if err := os.WriteFile(path, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}

	out, errOut, err := runSetup(t, Options{MCP: true, Clients: []string{"codex"}, Executable: "/opt/flowlyt"})
	if err != nil {
		t.Fatalf("run: %v\n%s", err, errOut)
	}
	if !strings.Contains(out, "Already configured.") {
		t.Errorf("existing entry should be reported as configured:\n%s", out)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != original {
		t.Errorf("existing flowlyt entry was clobbered:\n%s", data)
	}
	if exists(path + backupSuffix) {
		t.Error("unchanged file was backed up")
	}
}

// setup --upgrade must not print the banner twice.
func TestSetupUpgradePrintsOneBanner(t *testing.T) {
	testHome(t)
	server := releaseServer(t, "v9.9.9", []byte("new-binary"), false)
	exe := testExecutable(t)

	out, errOut, err := runSetup(t, Options{
		Upgrade:       true,
		Yes:           true,
		Executable:    exe,
		UpgradeAPIURL: server.URL + "/releases/latest",
	})
	if err != nil {
		t.Fatalf("setup --upgrade: %v\n%s", err, errOut)
	}
	if count := strings.Count(out, "From Hare Krishna Rai"); count != 1 {
		t.Errorf("banner printed %d times, want 1:\n%s", count, out)
	}
	if !strings.Contains(out, "Upgraded Flowlyt") {
		t.Errorf("missing upgrade status:\n%s", out)
	}
	data, err := os.ReadFile(exe)
	if err != nil || string(data) != "new-binary" {
		t.Errorf("binary = %q (%v), want new-binary", data, err)
	}
}

func TestDiffOpsBoundsLargeInputs(t *testing.T) {
	a := make([]string, maxDiffLines+1)
	ops := diffOps(a, []string{"changed"})
	if len(ops) != len(a)+1 || ops[0].kind != '-' || ops[len(ops)-1].kind != '+' {
		t.Fatalf("large diff = %d ops, want a replacement", len(ops))
	}
	if small := diffOps([]string{"a", "b"}, []string{"a", "c"}); len(small) != 3 {
		t.Fatalf("small diff = %v", small)
	}
}
