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
	stderrors "errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/harekrishnarai/flowlyt/v2/pkg/terminal"
)

// doctorSchemaVersion is bumped when the doctor JSON contract changes.
const doctorSchemaVersion = 1

// Check outcomes. Warnings ("!") do not fail the report.
const (
	checkPass = "pass"
	checkWarn = "warn"
	checkFail = "fail"
)

// doctorCheck is one diagnostic line.
type doctorCheck struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // pass | warn | fail
	Message string `json:"message"`
	Fix     string `json:"fix,omitempty"`
}

// doctorReport is the stable machine object of `flowlyt doctor --json`.
type doctorReport struct {
	SchemaVersion int           `json:"schema_version"`
	Version       string        `json:"version"`
	Commit        string        `json:"commit"`
	Healthy       bool          `json:"healthy"`
	Failures      int           `json:"failures"`
	Warnings      int           `json:"warnings"`
	Checks        []doctorCheck `json:"checks"`
}

// Doctor validates the installation and setup. The boolean is false when any
// check failed, which the CLI turns into exit code 1; warnings do not fail.
func Doctor(opts DiagnosticsOptions) (bool, error) {
	env, err := loadEnvironment(opts.GOOS)
	if err != nil {
		return false, err
	}

	exe, err := opts.executable()
	if err != nil {
		return false, err
	}
	if resolved, resolveErr := filepath.EvalSymlinks(exe); resolveErr == nil {
		exe = resolved
	}

	checks := []doctorCheck{checkExecutable(exe)}
	sum, sumErr := fileSHA256(exe)
	checks = append(checks,
		checkChecksum(sum, sumErr),
		checkVersion(opts.Version),
		checkConfigDir(opts.userConfigDir(env.home)),
	)
	checks = append(checks, checkSkills(env)...)
	checks = append(checks, checkMCPClients(env)...)
	goos, goarch := opts.platform()
	checks = append(checks, checkPlatform(goos))
	if !opts.Offline {
		checks = append(checks, checkRelease(opts, exe, sum, sumErr, goos, goarch))
	}

	report := doctorReport{
		SchemaVersion: doctorSchemaVersion,
		Version:       displayVersion(opts.Version),
		Commit:        displayCommit(opts.Commit),
		Healthy:       true,
	}
	for _, check := range checks {
		switch check.Status {
		case checkFail:
			report.Failures++
		case checkWarn:
			report.Warnings++
		}
	}
	report.Healthy = report.Failures == 0

	if opts.JSON {
		out := opts.Out
		if out == nil {
			out = os.Stdout
		}
		if err := writeJSONReport(out, report); err != nil {
			return report.Healthy, err
		}
		return report.Healthy, nil
	}

	t := opts.terminal()
	PrintBanner(t, opts.Version, opts.Commit)
	for _, check := range checks {
		renderCheck(t, check)
	}
	if report.Healthy {
		t.Success("No problems found.")
	} else {
		t.Printf("  %d check(s) failed.\n", report.Failures)
	}
	return report.Healthy, nil
}

// checkExecutable verifies the binary exists and can be read.
func checkExecutable(exe string) doctorCheck {
	check := doctorCheck{Name: "executable"}
	info, err := os.Stat(exe)
	switch {
	case err != nil:
		check.Status = checkFail
		check.Message = fmt.Sprintf("cannot access %s: %v", exe, err)
		check.Fix = "Reinstall Flowlyt from https://github.com/harekrishnarai/flowlyt/releases"
		return check
	case info.IsDir():
		check.Status = checkFail
		check.Message = fmt.Sprintf("%s is a directory, not a binary", exe)
		check.Fix = "Point PATH at the Flowlyt binary"
		return check
	}
	f, err := os.Open(exe)
	if err != nil {
		check.Status = checkFail
		check.Message = fmt.Sprintf("cannot read %s: %v", exe, err)
		check.Fix = "Fix the file permissions or reinstall Flowlyt"
		return check
	}
	_ = f.Close()
	check.Status = checkPass
	check.Message = fmt.Sprintf("%s is readable", exe)
	return check
}

// checkChecksum reports the computed binary digest.
func checkChecksum(sum string, err error) doctorCheck {
	check := doctorCheck{Name: "checksum"}
	if err != nil {
		check.Status = checkFail
		check.Message = "cannot compute SHA-256: " + err.Error()
		check.Fix = "Fix the file permissions or reinstall Flowlyt"
		return check
	}
	check.Status = checkPass
	check.Message = "SHA-256 " + sum
	return check
}

// checkVersion warns when the build carries no release version.
func checkVersion(version string) doctorCheck {
	check := doctorCheck{Name: "version"}
	if strings.TrimSpace(version) == "" || strings.TrimSpace(version) == "unknown" {
		check.Status = checkWarn
		check.Message = "version is not set"
		check.Fix = "Build with -ldflags \"-X main.version=<version>\" or install a release"
		return check
	}
	check.Status = checkPass
	check.Message = displayVersion(version)
	return check
}

// checkConfigDir verifies the configuration directory exists or could be
// created. The writability probe runs in a temporary directory so a check
// never mutates the user's configuration.
func checkConfigDir(dir string) doctorCheck {
	check := doctorCheck{Name: "config-dir"}
	info, err := os.Stat(dir)
	switch {
	case err == nil && info.IsDir():
		check.Status = checkPass
		check.Message = dir + " exists"
		return check
	case err == nil:
		check.Status = checkFail
		check.Message = dir + " is not a directory"
		check.Fix = "Move the file away or set PI_CONFIG_DIR to a directory"
		return check
	case !stderrors.Is(err, fs.ErrNotExist):
		check.Status = checkFail
		check.Message = fmt.Sprintf("cannot access %s: %v", dir, err)
		check.Fix = "Fix the directory permissions or set PI_CONFIG_DIR"
		return check
	}

	// Prove directories are creatable without creating the real one.
	tmp, tmpErr := os.MkdirTemp("", "flowlyt-doctor-*")
	if tmpErr != nil {
		check.Status = checkFail
		check.Message = "cannot create directories: " + tmpErr.Error()
		check.Fix = "Check the temporary directory permissions"
		return check
	}
	_ = os.Remove(tmp)

	check.Status = checkWarn
	check.Message = dir + " does not exist yet"
	check.Fix = "Create it: mkdir -p " + dir
	return check
}

// checkSkills inspects the shared skill and, for Claude Code, its linked copy.
func checkSkills(env environment) []doctorCheck {
	checks := []doctorCheck{skillCheck("agent-skill", inspectSkill(sharedSkillPath(env)))}
	if env.detected(ClientClaudeCode) {
		checks = append(checks, skillCheck("agent-skill (Claude Code)", inspectSkill(claudeSkillPath(env))))
	}
	return checks
}

// skillCheck turns a skill inspection into a diagnostic line.
func skillCheck(name string, status skillStatus) doctorCheck {
	check := doctorCheck{Name: name}
	switch {
	case status.State == statePresent && status.Matches:
		check.Status = checkPass
		check.Message = "installed and up to date (" + status.Path + ")"
	case status.State == stateMismatch:
		check.Status = checkWarn
		check.Message = "installed but differs from this Flowlyt build (" + status.Path + ")"
		check.Fix = "flowlyt setup --skill"
	case status.Error != "":
		check.Status = checkWarn
		check.Message = fmt.Sprintf("cannot read %s: %s", status.Path, status.Error)
		check.Fix = "flowlyt setup --skill"
	default:
		check.Status = checkWarn
		check.Message = "not installed (" + status.Path + ")"
		check.Fix = "flowlyt setup --skill"
	}
	return check
}

// checkMCPClients validates the MCP configuration of every detected client.
func checkMCPClients(env environment) []doctorCheck {
	clients, err := selectClients(nil, env)
	if err != nil {
		return []doctorCheck{{
			Name:    "mcp-config",
			Status:  checkFail,
			Message: err.Error(),
			Fix:     "flowlyt setup --client <name>",
		}}
	}
	if len(clients) == 0 {
		return []doctorCheck{{
			Name:    "mcp-config",
			Status:  checkPass,
			Message: "no supported MCP clients detected",
		}}
	}

	checks := make([]doctorCheck, 0, len(clients))
	for _, c := range clients {
		status := inspectMCPConfig(c, env.mcpConfigPath(c))
		check := doctorCheck{Name: "mcp-config (" + c.Label() + ")"}
		switch status.State {
		case stateConfigured:
			check.Status = checkPass
			check.Message = "configured (" + status.Path + ")"
		case stateInvalid:
			check.Status = checkFail
			check.Message = fmt.Sprintf("invalid configuration at %s: %s", status.Path, status.Error)
			check.Fix = "Fix or remove that file, then run: flowlyt setup --mcp"
		default:
			check.Status = checkWarn
			check.Message = "not configured (" + status.Path + ")"
			check.Fix = "flowlyt setup --mcp"
		}
		checks = append(checks, check)
	}
	return checks
}

// checkPlatform verifies Flowlyt ships for the target OS.
func checkPlatform(goos string) doctorCheck {
	check := doctorCheck{Name: "platform"}
	switch goos {
	case "linux", "darwin", "windows":
		check.Status = checkPass
		check.Message = goos + " is supported"
	default:
		check.Status = checkFail
		check.Message = goos + " is not supported"
		check.Fix = "Use Linux, macOS or Windows"
	}
	return check
}

// checkRelease compares the binary with the latest GitHub release without
// ever claiming a match it did not read from checksums.txt.
func checkRelease(opts DiagnosticsOptions, exe, sum string, sumErr error, goos, goarch string) doctorCheck {
	check := doctorCheck{Name: "release"}
	if sumErr != nil {
		check.Status = checkWarn
		check.Message = "unknown: the local checksum could not be computed"
		check.Fix = "Fix the binary permissions and rerun: flowlyt doctor"
		return check
	}

	u := &upgrader{
		apiURL:  opts.releaseAPIURL(),
		client:  opts.httpClient(),
		version: opts.Version,
		goos:    goos,
		goarch:  goarch,
		exe:     exe,
	}
	release, err := u.latestRelease(opts.context())
	if err != nil {
		check.Status = checkWarn
		check.Message = "cannot reach GitHub releases: " + shortError(err)
		check.Fix = "Check network access or run: flowlyt doctor --offline"
		return check
	}

	assetName := u.assetName()
	checksums, err := u.downloadChecksums(opts.context(), release)
	if err != nil {
		check.Status = checkWarn
		check.Message = fmt.Sprintf("unknown: checksums.txt for %s is unavailable: %s", release.TagName, shortError(err))
		check.Fix = "Run: flowlyt doctor --offline"
		return check
	}
	expected, err := checksumFor(checksums, assetName)
	if err != nil {
		check.Status = checkWarn
		check.Message = fmt.Sprintf("unknown: %v", err)
		check.Fix = "Run: flowlyt doctor --offline"
		return check
	}

	if strings.EqualFold(expected, sum) {
		check.Status = checkPass
		check.Message = fmt.Sprintf("binary matches %s checksums.txt (%s)", release.TagName, assetName)
		return check
	}
	if versionsEqual(opts.Version, release.TagName) {
		check.Status = checkFail
		check.Message = fmt.Sprintf("binary does not match %s checksums.txt for %s", release.TagName, assetName)
		check.Fix = "Reinstall the official release or run: flowlyt upgrade"
		return check
	}
	check.Status = checkWarn
	check.Message = fmt.Sprintf("unknown: local version %s differs from latest %s", displayVersion(opts.Version), displayVersion(release.TagName))
	check.Fix = "Run: flowlyt upgrade"
	return check
}

// shortError keeps a diagnostic on one line and bounded in length.
func shortError(err error) string {
	const limit = 160
	text := strings.Join(strings.Fields(err.Error()), " ")
	if len(text) > limit {
		text = text[:limit] + "..."
	}
	return text
}

// versionsEqual compares two version strings after normalizing their prefix.
func versionsEqual(a, b string) bool {
	normalize := func(value string) string {
		return strings.TrimPrefix(strings.TrimSpace(value), "v")
	}
	return normalize(a) == normalize(b)
}

// renderCheck prints one ✓/!/✗ line with its one-line fix.
func renderCheck(t *terminal.Terminal, check doctorCheck) {
	symbol, color := "✓", terminal.ColorSuccess
	switch check.Status {
	case checkWarn:
		symbol, color = "!", terminal.ColorWarning
	case checkFail:
		symbol, color = "✗", terminal.ColorError
	}
	t.PrintStyled(symbol+" ", terminal.NewStyle().WithForeground(color).WithBold())
	t.Println(check.Name + ": " + check.Message)
	if check.Fix != "" {
		t.Printf("    fix: %s\n", check.Fix)
	}
}
