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

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/harekrishnarai/flowlyt/v2/pkg/rules"
)

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func serve(t *testing.T, input string) []rpcResponse {
	t.Helper()
	out := &bytes.Buffer{}
	server := NewServer(strings.NewReader(input), out, "test-version")
	if err := server.Serve(); err != nil {
		t.Fatalf("Serve() error: %v", err)
	}

	var responses []rpcResponse
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if line == "" {
			continue
		}
		var resp rpcResponse
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("invalid JSON-RPC response %q: %v", line, err)
		}
		responses = append(responses, resp)
	}
	return responses
}

// panicOnceWriter panics on its first write and behaves normally afterwards,
// which lets a test drive the per-request recover path.
type panicOnceWriter struct {
	buf      bytes.Buffer
	panicked bool
}

func (w *panicOnceWriter) Write(p []byte) (int, error) {
	if !w.panicked {
		w.panicked = true
		panic("boom")
	}
	return w.buf.Write(p)
}

// ServeContext must observe cancellation even while stdin stays open: an MCP
// client may hold the pipe open forever, and SIGINT/SIGTERM has to stop the
// server anyway.
func TestServeContextStopsWhenCanceled(t *testing.T) {
	in, inWriter := io.Pipe()
	defer inWriter.Close()
	defer in.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- NewServer(in, io.Discard, "test").ServeContext(ctx)
	}()

	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("ServeContext() = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ServeContext did not return after cancellation")
	}
}

func TestHandleLineRecoversFromPanic(t *testing.T) {
	out := &panicOnceWriter{}
	server := NewServer(strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n"), out, "test")
	if err := server.Serve(); err != nil {
		t.Fatalf("Serve() error: %v", err)
	}

	var resp rpcResponse
	if err := json.Unmarshal(bytes.TrimSpace(out.buf.Bytes()), &resp); err != nil {
		t.Fatalf("invalid JSON-RPC response %q: %v", out.buf.String(), err)
	}
	if resp.Error == nil {
		t.Fatalf("expected an error response, got %+v", resp)
	}
	if resp.Error.Code != -32603 {
		t.Fatalf("error code = %d, want -32603", resp.Error.Code)
	}
}

func TestNullIDIsNotification(t *testing.T) {
	responses := serve(t,
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`+"\n"+
			`{"jsonrpc":"2.0","id":7,"method":"ping"}`)

	if len(responses) != 1 {
		t.Fatalf("expected 1 response (null id is a notification), got %d: %+v", len(responses), responses)
	}
	if string(responses[0].ID) != "7" {
		t.Fatalf("response id = %s, want 7", responses[0].ID)
	}
}

func TestInitializeHandshake(t *testing.T) {
	input := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}` + "\n" +
		`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n"

	responses := serve(t, input)
	if len(responses) != 1 {
		t.Fatalf("expected 1 response (notification must be silent), got %d", len(responses))
	}

	var result struct {
		ProtocolVersion string `json:"protocolVersion"`
		Capabilities    struct {
			Tools json.RawMessage `json:"tools"`
		} `json:"capabilities"`
		ServerInfo struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(responses[0].Result, &result); err != nil {
		t.Fatalf("invalid initialize result: %v", err)
	}
	if result.ProtocolVersion != "2025-06-18" {
		t.Errorf("protocolVersion = %q, want 2025-06-18", result.ProtocolVersion)
	}
	if result.ServerInfo.Name != "flowlyt" || result.ServerInfo.Version != "test-version" {
		t.Errorf("serverInfo = %+v, want flowlyt/test-version", result.ServerInfo)
	}
	if result.Capabilities.Tools == nil {
		t.Error("capabilities.tools is missing")
	}
}

func TestToolsList(t *testing.T) {
	responses := serve(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`+"\n")
	if len(responses) != 1 {
		t.Fatalf("expected 1 response, got %d", len(responses))
	}

	var result struct {
		Tools []struct {
			Name        string                 `json:"name"`
			Description string                 `json:"description"`
			InputSchema map[string]interface{} `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(responses[0].Result, &result); err != nil {
		t.Fatalf("invalid tools/list result: %v", err)
	}

	want := map[string]bool{"scan_workflow": false, "scan_repo": false, "list_rules": false}
	for _, tool := range result.Tools {
		if _, ok := want[tool.Name]; ok {
			want[tool.Name] = true
		}
		if tool.Description == "" {
			t.Errorf("tool %q has no description", tool.Name)
		}
		if tool.InputSchema == nil {
			t.Errorf("tool %q has no inputSchema", tool.Name)
		}
	}
	for name, found := range want {
		if !found {
			t.Errorf("tool %q missing from tools/list", name)
		}
	}
}

func TestScanRepoDependabot(t *testing.T) {
	const vulnerable = `version: 2
updates:
  - package-ecosystem: bundler
    directory: "/"
    schedule: {interval: daily}
    insecure-external-code-execution: allow
`
	const workflow = `on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: curl https://example.com/install.sh | bash
`
	const high = "DEPENDABOT_INSECURE_EXECUTION"
	const medium = "DEPENDABOT_COOLDOWN_MISSING"
	for _, tc := range []struct {
		name, config, workflow, platform, severity string
		want                                       []string
		suppressed                                 int
		wantError                                  string
	}{
		{name: "with workflow", config: vulnerable, workflow: workflow, want: []string{high, medium}},
		{name: "only yaml", config: vulnerable, want: []string{high, medium}},
		{name: "severity", config: vulnerable, severity: "high", want: []string{high}},
		{name: "inline ignore", config: strings.Replace(vulnerable, "    insecure-", "    # flowlyt: ignore["+high+"]\n    insecure-", 1), want: []string{medium}, suppressed: 1},
		{name: "safe", config: strings.Replace(vulnerable, "insecure-external-code-execution: allow", "cooldown: {default-days: 7}", 1)},
		{name: "gitlab", config: vulnerable, platform: "gitlab"},
		{name: "invalid config with workflow", config: "updates: [", workflow: workflow, wantError: "dependabot.yml"},
		{name: "empty config", config: "", wantError: "dependabot.yaml"},
		{name: "missing ecosystem", config: "updates: [{}]", wantError: "package-ecosystem"},
		{name: "invalid workflow", config: vulnerable, workflow: "jobs: [", wantError: "workflows"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			write := func(path, content string) {
				t.Helper()
				path = filepath.Join(root, path)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			file := filepath.Join(".github", "dependabot.yaml")
			if tc.workflow != "" {
				file = filepath.Join(".github", "dependabot.yml")
				write(".github/workflows/build.yml", tc.workflow)
			}
			if tc.platform == "gitlab" {
				write(".gitlab-ci.yml", "build:\n  script: [echo ok]\n")
			}
			write(file, tc.config)
			args, err := json.Marshal(map[string]string{"path": root, "platform": tc.platform, "min_severity": tc.severity})
			if err != nil {
				t.Fatal(err)
			}
			result := scanRepoTool(args)
			text := result.Content[0].Text
			if tc.wantError != "" {
				if !result.IsError || !strings.Contains(text, tc.wantError) {
					t.Fatalf("expected error containing %q, got %s", tc.wantError, text)
				}
				return
			}
			if result.IsError {
				t.Fatal(text)
			}
			var output scanOutput
			if err := json.Unmarshal([]byte(text), &output); err != nil {
				t.Fatal(err)
			}
			var got []string
			var foundWorkflow bool
			for _, finding := range output.Findings {
				if finding.RuleID == "MALICIOUS_CURL_PIPE_BASH" {
					foundWorkflow = true
				}
				if strings.HasPrefix(finding.RuleID, "DEPENDABOT_") {
					if finding.FilePath != file || finding.LineNumber < 1 {
						t.Errorf("incorrect location: %+v", finding)
					}
					got = append(got, finding.RuleID)
				}
			}
			if tc.workflow != "" && !foundWorkflow {
				t.Error("workflow finding lost")
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
			if output.Summary.Total != len(output.Findings) || output.Summary.Suppressed != tc.suppressed {
				t.Errorf("unexpected summary: %+v", output.Summary)
			}
		})
	}
}

func TestScanWorkflowTool(t *testing.T) {
	workflow := `name: vulnerable
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: curl https://example.com/install.sh | bash
`
	args, err := json.Marshal(map[string]interface{}{"workflow": workflow})
	if err != nil {
		t.Fatal(err)
	}
	request, err := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]interface{}{
			"name":      "scan_workflow",
			"arguments": json.RawMessage(args),
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	responses := serve(t, string(request)+"\n")
	if len(responses) != 1 {
		t.Fatalf("expected 1 response, got %d", len(responses))
	}
	if responses[0].Error != nil {
		t.Fatalf("unexpected RPC error: %+v", responses[0].Error)
	}

	var result struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(responses[0].Result, &result); err != nil {
		t.Fatalf("invalid tools/call result: %v", err)
	}
	if result.IsError {
		t.Fatalf("scan_workflow returned an error: %+v", result.Content)
	}
	if len(result.Content) != 1 || result.Content[0].Type != "text" {
		t.Fatalf("unexpected content: %+v", result.Content)
	}

	var payload struct {
		Findings []rules.Finding `json:"findings"`
	}
	if err := json.Unmarshal([]byte(result.Content[0].Text), &payload); err != nil {
		t.Fatalf("tool content is not JSON findings: %v", err)
	}

	found := false
	for _, finding := range payload.Findings {
		if finding.RuleID == "MALICIOUS_CURL_PIPE_BASH" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected MALICIOUS_CURL_PIPE_BASH in findings, got %+v", payload.Findings)
	}
}

func TestScanWorkflowToolRejectsEmptyInput(t *testing.T) {
	request := `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"scan_workflow","arguments":{}}}` + "\n"
	responses := serve(t, request)
	if len(responses) != 1 {
		t.Fatalf("expected 1 response, got %d", len(responses))
	}

	var result struct {
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(responses[0].Result, &result); err != nil {
		t.Fatalf("invalid tools/call result: %v", err)
	}
	if !result.IsError {
		t.Error("expected isError=true for missing workflow input")
	}
}

// TestScanWorkflowHonorsInlineIgnores verifies that the MCP scan path applies
// the same inline suppression comments as the CLI.
func TestScanWorkflowHonorsInlineIgnores(t *testing.T) {
	workflow := `name: vulnerable
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      # flowlyt: ignore[MALICIOUS_CURL_PIPE_BASH]
      - run: curl https://example.com/install.sh | bash
`
	args, err := json.Marshal(map[string]interface{}{"workflow": workflow})
	if err != nil {
		t.Fatal(err)
	}
	request, err := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      9,
		"method":  "tools/call",
		"params": map[string]interface{}{
			"name":      "scan_workflow",
			"arguments": json.RawMessage(args),
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	responses := serve(t, string(request)+"\n")
	if len(responses) != 1 {
		t.Fatalf("expected 1 response, got %d", len(responses))
	}
	if responses[0].Error != nil {
		t.Fatalf("unexpected RPC error: %+v", responses[0].Error)
	}

	var result struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(responses[0].Result, &result); err != nil {
		t.Fatalf("invalid tools/call result: %v", err)
	}
	if len(result.Content) != 1 {
		t.Fatalf("unexpected content: %+v", result.Content)
	}

	var payload struct {
		Summary struct {
			Suppressed int `json:"suppressed"`
		} `json:"summary"`
		Findings []rules.Finding `json:"findings"`
	}
	if err := json.Unmarshal([]byte(result.Content[0].Text), &payload); err != nil {
		t.Fatalf("tool content is not JSON: %v", err)
	}
	for _, finding := range payload.Findings {
		if finding.RuleID == "MALICIOUS_CURL_PIPE_BASH" {
			t.Errorf("ignored rule was still reported: %+v", finding)
		}
	}
	if payload.Summary.Suppressed == 0 {
		t.Error("summary.suppressed = 0, want at least 1")
	}
}
