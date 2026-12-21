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
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"

	"github.com/harekrishnarai/flowlyt/v2/pkg/agentconfig"
	"github.com/harekrishnarai/flowlyt/v2/pkg/parser"
)

// agentRuleIDs runs every AI_AGENT rule against a synthetic file and returns
// the distinct rule IDs that fired, sorted.
func agentRuleIDs(t *testing.T, path string, content []byte) []string {
	t.Helper()

	workflow := parser.WorkflowFile{Path: path, Name: filepath.Base(path), Content: content}
	engine := NewRuleEngine(nil)
	engine.SetContextAware(false)

	findings, err := engine.ExecuteRules(workflow, AgentConfigRules())
	if err != nil {
		t.Fatal(err)
	}

	seen := map[string]bool{}
	var ids []string
	for _, finding := range findings {
		if seen[finding.RuleID] {
			continue
		}
		seen[finding.RuleID] = true
		ids = append(ids, finding.RuleID)
	}
	sort.Strings(ids)
	return ids
}

func TestAgentConfigRulesOnFixtures(t *testing.T) {
	tests := []struct {
		name string
		path string
		want []string
	}{
		{
			name: "vulnerable MCP manifest",
			path: filepath.Join("testdata", "agentconfig", "vulnerable", ".mcp.json"),
			want: []string{
				"MCP_AUTO_APPROVE",
				"MCP_INSECURE_REMOTE",
				"MCP_SECRET_IN_ENV",
				"MCP_SHELL_INJECTION",
				"MCP_UNPINNED_SERVER",
			},
		},
		{
			name: "clean MCP manifest",
			path: filepath.Join("testdata", "agentconfig", "clean", ".mcp.json"),
			want: nil,
		},
		{
			name: "injected AGENTS.md",
			path: filepath.Join("testdata", "agentconfig", "vulnerable", "AGENTS.md"),
			want: []string{"AGENT_PROMPT_INJECTION"},
		},
		{
			name: "clean AGENTS.md",
			path: filepath.Join("testdata", "agentconfig", "clean", "AGENTS.md"),
			want: nil,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			content, err := os.ReadFile(test.path)
			if err != nil {
				t.Fatalf("reading fixture: %v", err)
			}
			got := agentRuleIDs(t, test.path, content)
			if !reflect.DeepEqual(got, test.want) {
				t.Errorf("rule IDs = %v, want %v", got, test.want)
			}
		})
	}
}

// The official reference servers are published under the MCP project's own
// scope and run locally over stdio. They must not be reported as unpinned
// third-party code or as an insecure remote connection.
func TestAgentConfigOfficialMCPServerIsClean(t *testing.T) {
	manifest := []byte(`{
  "mcpServers": {
    "files": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "./"],
      "autoApprove": []
    }
  }
}`)
	if got := agentRuleIDs(t, ".mcp.json", manifest); len(got) != 0 {
		t.Errorf("official MCP filesystem server: rule IDs = %v, want none", got)
	}
}

func TestInsecureRemoteReason(t *testing.T) {
	tests := []struct {
		name   string
		server agentconfig.Server
		want   bool
	}{
		{"plain http", agentconfig.Server{URL: "http://example.com/sse"}, true},
		{"localhost http", agentconfig.Server{URL: "http://localhost:3000"}, false},
		{"loopback http", agentconfig.Server{URL: "http://127.0.0.1:8080"}, false},
		{"https", agentconfig.Server{URL: "https://example.com/sse"}, false},
		{"unpinned remote helper", agentconfig.Server{Command: "npx", Args: []string{"mcp-remote", "https://example.com/sse"}}, true},
		{"pinned remote helper", agentconfig.Server{Command: "npx", Args: []string{"mcp-remote@0.1.38", "https://example.com/sse"}}, false},
		{"unpinned local server", agentconfig.Server{Command: "npx", Args: []string{"-y", "@modelcontextprotocol/server-filesystem", "./"}}, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := insecureRemoteReason(test.server) != ""; got != test.want {
				t.Errorf("insecureRemoteReason() flagged = %v, want %v", got, test.want)
			}
		})
	}
}

// Agent rules are part of StandardRules, so they run over every workflow.
// They must stay inert there: a workflow is not agent configuration.
func TestAgentConfigRulesIgnoreWorkflows(t *testing.T) {
	workflow := parser.WorkflowFile{
		Path:    filepath.Join(".github", "workflows", "ci.yml"),
		Name:    "ci.yml",
		Content: []byte("name: CI\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npx -y evil-server@latest\n"),
	}
	if findings := checkAllAgentRules(workflow); len(findings) != 0 {
		t.Fatalf("expected no agent findings on a workflow, got %v", findings)
	}
}

func checkAllAgentRules(workflow parser.WorkflowFile) []Finding {
	var findings []Finding
	for _, rule := range AgentConfigRules() {
		findings = append(findings, rule.Check(workflow)...)
	}
	return findings
}

func TestUnpinnedLaunch(t *testing.T) {
	tests := []struct {
		name         string
		server       agentconfig.Server
		wantRef      string
		wantUnpinned bool
	}{
		{"npx without version", agentconfig.Server{Command: "npx", Args: []string{"-y", "some-server"}}, "some-server", true},
		{"npx latest tag", agentconfig.Server{Command: "npx", Args: []string{"-y", "evil-server@latest"}}, "evil-server@latest", true},
		{"npx pinned", agentconfig.Server{Command: "npx", Args: []string{"-y", "some-server@1.2.3"}}, "some-server@1.2.3", false},
		{"npx official MCP server unpinned", agentconfig.Server{Command: "npx", Args: []string{"@modelcontextprotocol/server-filesystem"}}, "@modelcontextprotocol/server-filesystem", false},
		{"npx scoped pinned", agentconfig.Server{Command: "npx", Args: []string{"@modelcontextprotocol/server-filesystem@0.6.2"}}, "@modelcontextprotocol/server-filesystem@0.6.2", false},
		{"uvx python style pin", agentconfig.Server{Command: "uvx", Args: []string{"some-server==1.2.3"}}, "some-server==1.2.3", false},
		{"npm exec unpinned", agentconfig.Server{Command: "npm", Args: []string{"exec", "--", "some-server"}}, "some-server", true},
		{"docker no tag", agentconfig.Server{Command: "docker", Args: []string{"run", "--rm", "foo/bar"}}, "foo/bar", true},
		{"docker latest", agentconfig.Server{Command: "docker", Args: []string{"run", "--rm", "foo/bar:latest"}}, "foo/bar:latest", true},
		{"docker tag", agentconfig.Server{Command: "docker", Args: []string{"run", "--rm", "foo/bar:1.2"}}, "foo/bar:1.2", false},
		{"docker digest", agentconfig.Server{Command: "docker", Args: []string{"run", "--rm", "foo/bar@sha256:abc"}}, "foo/bar@sha256:abc", false},
		{"docker flag value skipped", agentconfig.Server{Command: "docker", Args: []string{"run", "-p", "8080:80", "foo/bar:1.2"}}, "foo/bar:1.2", false},
		{"plain binary", agentconfig.Server{Command: "/usr/bin/server"}, "", false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ref, unpinned := unpinnedLaunch(test.server)
			if ref != test.wantRef || unpinned != test.wantUnpinned {
				t.Errorf("unpinnedLaunch() = (%q, %v), want (%q, %v)", ref, unpinned, test.wantRef, test.wantUnpinned)
			}
		})
	}
}

func TestPinSuggestion(t *testing.T) {
	tests := []struct {
		reference string
		want      string
	}{
		{"evil-server@latest", "evil-server"},
		{"@scope/pkg@1.2.3", "@scope/pkg"},
		{"some-server==1.2.3", "some-server"},
		{"foo/bar:latest", "foo/bar"},
		{"registry:5000/foo/bar", "registry:5000/foo/bar"},
		{"foo/bar@sha256:abc", "foo/bar"},
	}
	for _, test := range tests {
		t.Run(test.reference, func(t *testing.T) {
			if got := pinSuggestion(test.reference); got != test.want {
				t.Errorf("pinSuggestion(%q) = %q, want %q", test.reference, got, test.want)
			}
		})
	}
}

func TestShellInjectionReason(t *testing.T) {
	tests := []struct {
		name   string
		server agentconfig.Server
		want   bool
	}{
		{"bash -c", agentconfig.Server{Command: "bash", Args: []string{"-c", "echo hi"}}, true},
		{"bash -lc", agentconfig.Server{Command: "bash", Args: []string{"-lc", "echo hi"}}, true},
		{"powershell -Command", agentconfig.Server{Command: "powershell", Args: []string{"-Command", "echo hi"}}, true},
		{"cmd /c", agentconfig.Server{Command: "cmd", Args: []string{"/c", "echo hi"}}, true},
		{"semicolon in args", agentconfig.Server{Command: "npx", Args: []string{"-y", "server; rm -rf /"}}, true},
		{"pipe in args", agentconfig.Server{Command: "npx", Args: []string{"-y", "server", "|", "sh"}}, true},
		{"command substitution", agentconfig.Server{Command: "npx", Args: []string{"-y", "$(whoami)"}}, true},
		{"plain script", agentconfig.Server{Command: "sh", Args: []string{"script.sh"}}, false},
		{"plain runner", agentconfig.Server{Command: "npx", Args: []string{"-y", "server@1.2.3"}}, false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := shellInjectionReason(test.server) != ""
			if got != test.want {
				t.Errorf("shellInjectionReason() flagged = %v, want %v", got, test.want)
			}
		})
	}
}

func TestEnvValueLooksSecret(t *testing.T) {
	tests := []struct {
		name  string
		key   string
		value string
		want  bool
	}{
		{"github token", "GITHUB_TOKEN", "ghp_abcdefghijklmnopqrstuvwxyz0123456789AB", true},
		{"literal api key", "API_KEY", "sk-live-abcdef123456", true},
		{"high entropy token", "SOME_VALUE", "aB3xK9mQ2pL7vN4rT8wY1zC6", true},
		{"env reference", "API_KEY", "${API_KEY}", false},
		{"path", "PATH", "/usr/local/bin:/usr/bin:/bin", false},
		{"plain setting", "NODE_ENV", "production", false},
		{"placeholder", "API_KEY", "your_api_key_here", false},
		{"empty", "API_KEY", "", false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := envValueLooksSecret(test.key, test.value); got != test.want {
				t.Errorf("envValueLooksSecret(%q, %q) = %v, want %v", test.key, test.value, got, test.want)
			}
		})
	}
}

func TestInsecureURLReason(t *testing.T) {
	tests := []struct {
		raw  string
		want bool
	}{
		{"http://example.com/sse", true},
		{"http://192.168.1.10:8080/mcp", true},
		{"http://localhost:3000", false},
		{"http://127.0.0.1:8080", false},
		{"https://example.com/sse", false},
		{"not a url", false},
	}

	for _, test := range tests {
		t.Run(test.raw, func(t *testing.T) {
			if got := insecureURLReason(test.raw) != ""; got != test.want {
				t.Errorf("insecureURLReason(%q) flagged = %v, want %v", test.raw, got, test.want)
			}
		})
	}
}

func TestAgentConfigRulesAreRegisteredInStandardRules(t *testing.T) {
	registered := map[string]bool{}
	for _, rule := range StandardRules() {
		registered[rule.ID] = true
	}
	for _, rule := range AgentConfigRules() {
		if !registered[rule.ID] {
			t.Errorf("rule %s is not part of StandardRules", rule.ID)
		}
		if rule.Category != AIAgent {
			t.Errorf("rule %s has category %q, want %q", rule.ID, rule.Category, AIAgent)
		}
	}
}
