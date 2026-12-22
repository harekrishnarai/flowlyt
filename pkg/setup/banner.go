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
	"strings"

	"github.com/harekrishnarai/flowlyt/v2/pkg/terminal"
)

// flowlytCyan is the brand accent used for the wordmark. It is an RGB value so
// true-color terminals get the exact shade while the terminal package degrades
// it to 256 colors elsewhere.
var flowlytCyan = terminal.RGB(34, 211, 238)

// wordmark spells FLOWLYT in a compact four-row ASCII font.
var wordmark = []string{
	` ___   _      ___    _      _    _     __   __  _____`,
	`| __| | |    / _ \   \ \ /\ / / | |    \ \ / / |_   _|`,
	`| _|  | |__  | (_) |  \ V  V /  | |__   \ V /    | |`,
	`|_|   |____| \___/     \_/\_/   |____|   |_|     |_|`,
}

// PrintBanner writes the branded setup/upgrade banner. It must only be called
// from the setup and upgrade commands: scan and mcp output is machine-readable.
//
// The terminal package already suppresses color for non-TTY writers and when
// NO_COLOR is set, so the banner stays plain text in logs and tests.
func PrintBanner(t *terminal.Terminal, version, commit string) {
	title := terminal.NewStyle().WithForeground(flowlytCyan).WithBold()
	meta := terminal.NewStyle().WithForeground(terminal.ColorBrightBlack)

	for _, line := range wordmark {
		t.PrintlnStyled(line, title)
	}
	t.Println("")
	t.PrintlnStyled("From Hare Krishna Rai (github.com/harekrishnarai)", meta)
	t.PrintlnStyled("version: "+displayVersion(version)+"  commit: "+displayCommit(commit), meta)
	t.Println("")
}

// displayVersion renders a version for humans, always prefixed with a single
// "v" and falling back to "unknown".
func displayVersion(version string) string {
	version = strings.TrimSpace(version)
	if version == "" {
		return "unknown"
	}
	if strings.HasPrefix(version, "v") {
		return version
	}
	return "v" + version
}

// displayCommit shortens a VCS revision for display and falls back to
// "unknown" when the build carries no commit information.
func displayCommit(commit string) string {
	commit = strings.TrimSpace(commit)
	if commit == "" || commit == "unknown" {
		return "unknown"
	}
	if len(commit) > 7 {
		return commit[:7]
	}
	return commit
}
