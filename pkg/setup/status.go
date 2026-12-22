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
	"io/fs"
	"os"

	"github.com/harekrishnarai/flowlyt/v2/pkg/terminal"
	"github.com/harekrishnarai/flowlyt/v2/skills"
)

// statusSchemaVersion is bumped when the JSON contract changes so consumers
// (plugins, CI gates) can pin it.
const statusSchemaVersion = 1

// Configuration states shared by the status and doctor reports.
const (
	stateConfigured = "configured"
	stateAbsent     = "absent"
	stateInvalid    = "invalid"
	statePresent    = "present"
	stateMismatch   = "mismatch"
)

// mcpStatus describes the Flowlyt MCP entry in one client's configuration.
type mcpStatus struct {
	Path  string `json:"path,omitempty"`
	State string `json:"state"` // configured | absent | invalid
	Error string `json:"error,omitempty"`
}

// skillStatus describes the agent skill file for one client.
type skillStatus struct {
	Path    string `json:"path,omitempty"`
	State   string `json:"state"` // present | absent | mismatch
	Matches bool   `json:"matches"`
	Error   string `json:"error,omitempty"`
}

// clientStatus is the setup state of one detected client.
type clientStatus struct {
	Client   string       `json:"client"`
	Label    string       `json:"label"`
	Detected bool         `json:"detected"`
	MCP      mcpStatus    `json:"mcp"`
	Skill    *skillStatus `json:"skill,omitempty"`
}

// statusReport is the stable machine object emitted by `flowlyt status --json`.
type statusReport struct {
	SchemaVersion int            `json:"schema_version"`
	Version       string         `json:"version"`
	Commit        string         `json:"commit"`
	Healthy       bool           `json:"healthy"`
	Clients       []clientStatus `json:"clients"`
}

// Status reports the skill and MCP configuration of every detected client.
// The boolean is false when anything detected is missing or invalid, which the
// CLI turns into exit code 1. JSON mode prints no banner.
func Status(opts DiagnosticsOptions) (bool, error) {
	env, err := loadEnvironment(opts.GOOS)
	if err != nil {
		return false, err
	}

	report, err := buildStatusReport(env, opts)
	if err != nil {
		return false, err
	}

	if opts.JSON {
		out := opts.Out
		if out == nil {
			out = os.Stdout
		}
		if err := writeJSONReport(out, report); err != nil {
			return false, err
		}
		return report.Healthy, nil
	}

	t := opts.terminal()
	PrintBanner(t, opts.Version, opts.Commit)
	renderStatus(t, report)
	return report.Healthy, nil
}

// buildStatusReport inspects the environment without modifying it.
func buildStatusReport(env environment, opts DiagnosticsOptions) (statusReport, error) {
	clients, err := selectClients(nil, env)
	if err != nil {
		return statusReport{}, err
	}

	report := statusReport{
		SchemaVersion: statusSchemaVersion,
		Version:       displayVersion(opts.Version),
		Commit:        displayCommit(opts.Commit),
		Healthy:       true,
		Clients:       make([]clientStatus, 0, len(clients)),
	}
	for _, c := range clients {
		status := clientStatus{
			Client:   string(c),
			Label:    c.Label(),
			Detected: true,
			MCP:      inspectMCPConfig(c, env.mcpConfigPath(c)),
		}
		switch c {
		case ClientCodex, ClientOpenCode:
			skill := inspectSkill(sharedSkillPath(env))
			status.Skill = &skill
		case ClientClaudeCode:
			skill := inspectSkill(claudeSkillPath(env))
			status.Skill = &skill
		}

		if status.MCP.State != stateConfigured {
			report.Healthy = false
		}
		if status.Skill != nil && (status.Skill.State != statePresent || !status.Skill.Matches) {
			report.Healthy = false
		}
		report.Clients = append(report.Clients, status)
	}
	return report, nil
}

// inspectSkill compares a skill file with the embedded copy.
func inspectSkill(path string) skillStatus {
	status := skillStatus{Path: path}
	data, err := os.ReadFile(path)
	switch {
	case stderrors.Is(err, fs.ErrNotExist):
		status.State = stateAbsent
		return status
	case err != nil:
		status.State = stateAbsent
		status.Error = err.Error()
		return status
	}
	status.Matches = bytes.Equal(data, skills.Flowlyt)
	status.State = statePresent
	if !status.Matches {
		status.State = stateMismatch
	}
	return status
}

// inspectMCPConfig reads a client's configuration without writing it. It
// shares the schema helpers of the setup merge (mcpSectionKey and
// hasCodexServer), so status, doctor and setup agree on what configured means.
func inspectMCPConfig(c Client, path string) mcpStatus {
	status := mcpStatus{Path: path}
	data, err := os.ReadFile(path)
	switch {
	case stderrors.Is(err, fs.ErrNotExist):
		status.State = stateAbsent
		return status
	case err != nil:
		status.State = stateInvalid
		status.Error = err.Error()
		return status
	}

	if c == ClientCodex {
		if hasCodexServer(string(data)) {
			status.State = stateConfigured
		} else {
			status.State = stateAbsent
		}
		return status
	}

	var document any
	if err := json.Unmarshal(data, &document); err != nil {
		status.State = stateInvalid
		status.Error = "invalid JSON: " + err.Error()
		return status
	}
	root, ok := document.(map[string]any)
	if !ok {
		status.State = stateInvalid
		status.Error = "top-level JSON value is not an object"
		return status
	}

	key, err := mcpSectionKey(c)
	if err != nil {
		status.State = stateInvalid
		status.Error = err.Error()
		return status
	}
	sectionValue, ok := root[key]
	if !ok {
		status.State = stateAbsent
		return status
	}
	section, ok := sectionValue.(map[string]any)
	if !ok {
		status.State = stateInvalid
		status.Error = fmt.Sprintf("%q is not an object", key)
		return status
	}
	serverValue, ok := section[mcpServerName]
	if !ok {
		status.State = stateAbsent
		return status
	}
	server, ok := serverValue.(map[string]any)
	if !ok {
		status.State = stateInvalid
		status.Error = fmt.Sprintf("%q entry is not an object", mcpServerName)
		return status
	}
	if _, ok := server["command"]; !ok {
		status.State = stateInvalid
		status.Error = fmt.Sprintf("%q entry has no command", mcpServerName)
		return status
	}
	status.State = stateConfigured
	return status
}

// renderStatus prints the human-readable status report.
func renderStatus(t *terminal.Terminal, report statusReport) {
	if len(report.Clients) == 0 {
		t.Info("No supported MCP clients detected.")
	} else {
		for _, c := range report.Clients {
			t.Section(c.Label)
			t.KeyValue("MCP", describeMCP(c.MCP), 8)
			if c.Skill != nil {
				t.KeyValue("Skill", describeSkill(*c.Skill), 8)
			}
		}
	}

	if report.Healthy {
		t.Success("Setup is complete.")
		return
	}
	t.Warning("Setup is incomplete.")
	t.Printf("  Run: flowlyt setup\n")
}

// describeMCP renders an MCP state with its path.
func describeMCP(status mcpStatus) string {
	text := fmt.Sprintf("%s (%s)", status.State, status.Path)
	if status.Error != "" {
		text += ": " + status.Error
	}
	return text
}

// describeSkill renders a skill state with its path.
func describeSkill(status skillStatus) string {
	text := fmt.Sprintf("%s (%s)", status.State, status.Path)
	if status.Error != "" {
		text += ": " + status.Error
	}
	return text
}
