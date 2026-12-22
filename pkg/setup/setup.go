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

// Package setup installs the Flowlyt agent skill and MCP server configuration
// for supported clients, and upgrades the Flowlyt binary from GitHub releases.
package setup

import (
	"context"
	stderrors "errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/harekrishnarai/flowlyt/v2/pkg/terminal"
)

// EnvConfigDir is a test-only override for the user's config directory
// (normally $HOME/.config). It keeps tests away from a real home directory.
const EnvConfigDir = "FLOWLYT_SETUP_CONFIG_DIR"

// Client identifies a supported MCP client.
type Client string

// Supported MCP clients.
const (
	ClientCodex         Client = "codex"
	ClientOpenCode      Client = "opencode"
	ClientClaudeCode    Client = "claude-code"
	ClientClaudeDesktop Client = "claude-desktop"
)

// clientOrder is the order clients are reported in.
var clientOrder = []Client{ClientCodex, ClientOpenCode, ClientClaudeCode, ClientClaudeDesktop}

// Valid reports whether c is a supported client name.
func (c Client) Valid() bool {
	for _, known := range clientOrder {
		if c == known {
			return true
		}
	}
	return false
}

// Label returns the human-readable client name.
func (c Client) Label() string {
	switch c {
	case ClientCodex:
		return "Codex"
	case ClientOpenCode:
		return "OpenCode"
	case ClientClaudeCode:
		return "Claude Code"
	case ClientClaudeDesktop:
		return "Claude Desktop"
	default:
		return string(c)
	}
}

// Options configures Run.
type Options struct {
	// Version and Commit are shown in the banner.
	Version string
	Commit  string

	// Skill, MCP and Upgrade select the actions. With none set, Run installs
	// the skill and MCP configuration (never an upgrade).
	Skill   bool
	MCP     bool
	Upgrade bool

	DryRun bool
	Yes    bool
	// Clients restricts the work to the named clients. Empty means detect.
	Clients []string

	// Executable is the absolute Flowlyt path written to MCP configuration.
	// Empty resolves the running binary.
	Executable string

	Out io.Writer
	Err io.Writer
	In  io.Reader

	// GOOS overrides the runtime OS (tests).
	GOOS string
	// UpgradeAPIURL and HTTPClient are passed to the upgrade step (tests).
	UpgradeAPIURL string
	HTTPClient    *http.Client
}

// Run installs the skill and/or MCP configuration and optionally upgrades
// Flowlyt. It prints the branded banner before doing any work.
func Run(ctx context.Context, opts Options) error {
	out := opts.Out
	if out == nil {
		out = os.Stdout
	}
	errOut := opts.Err
	if errOut == nil {
		errOut = os.Stderr
	}
	in := opts.In
	if in == nil {
		in = os.Stdin
	}

	t := terminal.New(out, errOut)
	PrintBanner(t, opts.Version, opts.Commit)

	env, err := loadEnvironment(opts.GOOS)
	if err != nil {
		t.ErrorMsg(err.Error())
		return err
	}

	clients, err := selectClients(opts.Clients, env)
	if err != nil {
		t.ErrorMsg(err.Error())
		return err
	}

	skill, mcp := opts.Skill, opts.MCP
	if !skill && !mcp && !opts.Upgrade {
		skill, mcp = true, true
	}

	var errs []error
	if skill {
		errs = append(errs, installSkills(t, env, clients, opts.DryRun))
	}
	if mcp {
		exe, err := resolveExecutable(opts.Executable)
		if err != nil {
			t.ErrorMsg("MCP configuration: " + err.Error())
			errs = append(errs, err)
		} else {
			errs = append(errs, configureMCP(t, env, clients, exe, opts.DryRun))
		}
	}
	if opts.Upgrade {
		errs = append(errs, runUpgrade(ctx, UpgradeOptions{
			Check:      opts.DryRun,
			Yes:        opts.Yes,
			Version:    opts.Version,
			Commit:     opts.Commit,
			Out:        out,
			Err:        errOut,
			In:         in,
			APIURL:     opts.UpgradeAPIURL,
			HTTPClient: opts.HTTPClient,
			GOOS:       env.goos,
			Executable: opts.Executable,
		}, false))
	}
	return stderrors.Join(errs...)
}

// environment holds the resolved user directories for one run.
type environment struct {
	home   string
	config string
	goos   string
}

// loadEnvironment resolves $HOME (honored over the OS lookup so tests and
// containers can redirect it), the config directory, and the target OS.
func loadEnvironment(goos string) (environment, error) {
	home, err := homeDir()
	if err != nil {
		return environment{}, err
	}
	if goos == "" {
		goos = runtime.GOOS
	}
	config := os.Getenv(EnvConfigDir)
	if config == "" {
		config = filepath.Join(home, ".config")
	}
	return environment{home: home, config: config, goos: goos}, nil
}

// homeDir prefers $HOME and only falls back to the OS account lookup.
func homeDir() (string, error) {
	if home := os.Getenv("HOME"); home != "" {
		return home, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot determine home directory: %w", err)
	}
	return home, nil
}

// mcpConfigPath returns the MCP configuration file each client reads.
func (e environment) mcpConfigPath(c Client) string {
	switch c {
	case ClientOpenCode:
		return filepath.Join(e.config, "opencode", "opencode.json")
	case ClientCodex:
		return filepath.Join(e.home, ".codex", "config.toml")
	case ClientClaudeCode:
		// Claude Code stores user-scope MCP servers beside its settings.
		return filepath.Join(e.home, ".claude.json")
	case ClientClaudeDesktop:
		switch e.goos {
		case "darwin":
			return filepath.Join(e.home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
		case "windows":
			base := os.Getenv("APPDATA")
			if base == "" {
				base = filepath.Join(e.home, "AppData", "Roaming")
			}
			return filepath.Join(base, "Claude", "claude_desktop_config.json")
		default:
			return filepath.Join(e.config, "Claude", "claude_desktop_config.json")
		}
	default:
		return ""
	}
}

// detected reports whether a client appears to be installed. A config file or
// its directory is enough evidence; we never probe running processes.
func (e environment) detected(c Client) bool {
	path := e.mcpConfigPath(c)
	if path == "" {
		return false
	}
	if exists(path) {
		return true
	}
	switch c {
	case ClientCodex:
		return exists(filepath.Join(e.home, ".codex"))
	case ClientOpenCode:
		return exists(filepath.Dir(path))
	case ClientClaudeCode:
		return exists(filepath.Join(e.home, ".claude"))
	case ClientClaudeDesktop:
		return exists(filepath.Dir(path))
	default:
		return false
	}
}

// exists reports whether path exists (following symlinks).
func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// selectClients validates an explicit --client list or detects installed
// clients. An empty result is valid: Run falls back to the shared skill path.
func selectClients(requested []string, env environment) ([]Client, error) {
	if len(requested) > 0 {
		return parseClients(requested)
	}
	var detected []Client
	for _, c := range clientOrder {
		if env.detected(c) {
			detected = append(detected, c)
		}
	}
	return detected, nil
}

// parseClients accepts repeatable and comma-separated client names.
func parseClients(values []string) ([]Client, error) {
	var clients []Client
	seen := make(map[Client]bool)
	for _, value := range values {
		for _, name := range strings.Split(value, ",") {
			name = strings.ToLower(strings.TrimSpace(name))
			if name == "" {
				continue
			}
			c := Client(name)
			if !c.Valid() {
				return nil, fmt.Errorf("unknown client %q (supported: %s)", name, strings.Join(clientNames(), ", "))
			}
			if !seen[c] {
				clients = append(clients, c)
				seen[c] = true
			}
		}
	}
	if len(clients) == 0 {
		return nil, fmt.Errorf("--client needs at least one of: %s", strings.Join(clientNames(), ", "))
	}
	return clients, nil
}

// clientNames lists supported client names in reporting order.
func clientNames() []string {
	names := make([]string, 0, len(clientOrder))
	for _, c := range clientOrder {
		names = append(names, string(c))
	}
	return names
}

// resolveExecutable returns the absolute Flowlyt path for MCP configuration.
func resolveExecutable(explicit string) (string, error) {
	if explicit != "" {
		return filepath.Abs(explicit)
	}
	exe, err := os.Executable()
	if err == nil {
		return filepath.Abs(exe)
	}
	if path, lookErr := exec.LookPath("flowlyt"); lookErr == nil {
		return filepath.Abs(path)
	}
	return "", fmt.Errorf("cannot determine the flowlyt executable path: %w", err)
}
