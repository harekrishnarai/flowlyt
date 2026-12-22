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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/harekrishnarai/flowlyt/v2/skills"
)

// newDiagnostics creates a sandboxed home, config directory and binary.
func newDiagnostics(t *testing.T) (opts DiagnosticsOptions, home, config string) {
	t.Helper()
	home = t.TempDir()
	config = filepath.Join(home, ".config")
	t.Setenv("HOME", home)
	t.Setenv(EnvConfigDir, config)

	exe := filepath.Join(home, "flowlyt")
	mustWrite(t, exe, []byte("flowlyt-binary"), 0o755)

	return DiagnosticsOptions{
		Version:    "2.3.1",
		Commit:     "abc1234",
		Executable: exe,
		Offline:    true,
		ConfigDir:  filepath.Join(home, ".raven"),
	}, home, config
}

// mustWrite writes a fixture file, creating its directory.
func mustWrite(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
}

func TestFileSHA256MatchesKnownBuffer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data")
	mustWrite(t, path, []byte("flowlyt"), 0o600)

	got, err := fileSHA256(path)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte("flowlyt"))
	if got != hex.EncodeToString(want[:]) {
		t.Fatalf("sha256 = %s, want %x", got, want)
	}
}

func TestDoctorOfflineIsDeterministic(t *testing.T) {
	opts, _, _ := newDiagnostics(t)
	opts.Offline = true

	var first, second bytes.Buffer
	opts.Out = &first
	healthy, err := Doctor(opts)
	if err != nil {
		t.Fatal(err)
	}
	opts.Out = &second
	healthyAgain, err := Doctor(opts)
	if err != nil {
		t.Fatal(err)
	}

	if !healthy || !healthyAgain {
		t.Fatalf("offline doctor should be healthy, got %v/%v:\n%s", healthy, healthyAgain, first.String())
	}
	if first.String() != second.String() {
		t.Fatalf("doctor output changed between runs:\n--- first\n%s\n--- second\n%s", first.String(), second.String())
	}
	for _, want := range []string{"From Hare Krishna Rai", "checksum: SHA-256", "platform: "} {
		if !strings.Contains(first.String(), want) {
			t.Errorf("doctor output missing %q:\n%s", want, first.String())
		}
	}
}

func TestDoctorFailsOnMalformedConfig(t *testing.T) {
	opts, _, config := newDiagnostics(t)
	mustWrite(t, filepath.Join(config, "opencode", "opencode.json"), []byte("{not json"), 0o600)

	var out bytes.Buffer
	opts.Out = &out
	healthy, err := Doctor(opts)
	if err != nil {
		t.Fatal(err)
	}
	if healthy {
		t.Fatalf("doctor passed a malformed config:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "invalid configuration") {
		t.Errorf("doctor did not report the malformed config:\n%s", out.String())
	}
}

func TestStatusJSONSchemaAndExitCodes(t *testing.T) {
	opts, home, config := newDiagnostics(t)
	opts.JSON = true
	var out bytes.Buffer
	opts.Out = &out

	// No detected client: nothing is missing, so the report is healthy.
	healthy, err := Status(opts)
	if err != nil {
		t.Fatal(err)
	}
	if !healthy {
		t.Fatalf("status with no clients should be healthy:\n%s", out.String())
	}

	// A detected client with no MCP entry and no skill fails.
	mustWrite(t, filepath.Join(config, "opencode", "opencode.json"), []byte("{}"), 0o600)
	out.Reset()
	healthy, err = Status(opts)
	if err != nil {
		t.Fatal(err)
	}
	if healthy {
		t.Fatalf("status should fail with a missing MCP entry and skill:\n%s", out.String())
	}

	report := decodeStatus(t, out.Bytes())
	if report.SchemaVersion != statusSchemaVersion {
		t.Errorf("schema_version = %d, want %d", report.SchemaVersion, statusSchemaVersion)
	}
	if len(report.Clients) != 1 || report.Clients[0].Client != string(ClientOpenCode) {
		t.Fatalf("clients = %+v, want one opencode entry", report.Clients)
	}
	if report.Clients[0].MCP.State != stateAbsent {
		t.Errorf("mcp state = %q, want %q", report.Clients[0].MCP.State, stateAbsent)
	}
	if report.Clients[0].Skill == nil || report.Clients[0].Skill.State != stateAbsent {
		t.Errorf("skill = %+v, want absent", report.Clients[0].Skill)
	}

	// Installing the skill and the MCP entry makes it healthy again.
	mustWrite(t, sharedSkillPath(environment{home: home}), skills.Flowlyt, 0o644)
	mustWrite(t, filepath.Join(config, "opencode", "opencode.json"),
		[]byte(`{"mcp":{"flowlyt":{"type":"local","command":["/bin/flowlyt","mcp"],"enabled":true}}}`), 0o600)
	out.Reset()
	healthy, err = Status(opts)
	if err != nil {
		t.Fatal(err)
	}
	if !healthy {
		t.Fatalf("status should pass once configured:\n%s", out.String())
	}

	report = decodeStatus(t, out.Bytes())
	client := report.Clients[0]
	if client.MCP.State != stateConfigured {
		t.Errorf("mcp state = %q, want %q", client.MCP.State, stateConfigured)
	}
	if client.Skill == nil || !client.Skill.Matches || client.Skill.State != statePresent {
		t.Errorf("skill = %+v, want present and matching", client.Skill)
	}

	// JSON mode must never print the banner.
	if strings.Contains(out.String(), "From Hare Krishna Rai") {
		t.Errorf("status --json printed the banner:\n%s", out.String())
	}
}

func TestStatusReportsMissingSkill(t *testing.T) {
	opts, home, _ := newDiagnostics(t)
	mustWrite(t, filepath.Join(home, ".codex", "config.toml"),
		[]byte("[mcp_servers.flowlyt]\ncommand = \"/bin/flowlyt\"\nargs = [\"mcp\"]\n"), 0o600)
	opts.JSON = true
	var out bytes.Buffer
	opts.Out = &out

	healthy, err := Status(opts)
	if err != nil {
		t.Fatal(err)
	}
	if healthy {
		t.Fatalf("status should fail when the skill is missing:\n%s", out.String())
	}
	report := decodeStatus(t, out.Bytes())
	if len(report.Clients) != 1 || report.Clients[0].Skill == nil || report.Clients[0].Skill.State != stateAbsent {
		t.Fatalf("skill state = %+v, want absent", report.Clients)
	}
	if report.Clients[0].MCP.State != stateConfigured {
		t.Errorf("mcp state = %q, want configured", report.Clients[0].MCP.State)
	}
}

func TestInfoPrintsBannerAndFields(t *testing.T) {
	opts, _, _ := newDiagnostics(t)
	opts.BuildDate = "2025-01-02T03:04:05Z"
	opts.Offline = false
	var out bytes.Buffer
	opts.Out = &out

	if err := Info(opts); err != nil {
		t.Fatal(err)
	}

	sum := sha256.Sum256([]byte("flowlyt-binary"))
	// Key/value padding collapses to single spaces for substring checks.
	normalized := strings.Join(strings.Fields(strings.ToLower(out.String())), " ")
	for _, want := range []string{
		"From Hare Krishna Rai",
		"version: v2.3.1",
		"commit: abc1234",
		"build date: 2025-01-02T03:04:05Z",
		"go version:",
		"os/arch:",
		"executable:",
		"sha-256: " + hex.EncodeToString(sum[:]),
		"config dir: " + opts.ConfigDir,
		"homebrew: no",
	} {
		if !strings.Contains(normalized, strings.ToLower(want)) {
			t.Errorf("info output missing %q:\n%s", want, out.String())
		}
	}
}

func TestInfoHonorsPIConfigDir(t *testing.T) {
	opts, _, _ := newDiagnostics(t)
	opts.ConfigDir = ""
	override := filepath.Join(t.TempDir(), "custom-config")
	t.Setenv(EnvConfigDirOverride, override)

	var out bytes.Buffer
	opts.Out = &out
	if err := Info(opts); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Config dir:") || !strings.Contains(out.String(), override) {
		t.Errorf("info did not honor %s:\n%s", EnvConfigDirOverride, out.String())
	}
}

// decodeStatus parses a status JSON document.
func decodeStatus(t *testing.T, data []byte) statusReport {
	t.Helper()
	var report statusReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("decode status JSON: %v\n%s", err, data)
	}
	return report
}
