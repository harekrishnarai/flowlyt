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
	"fmt"
	"path/filepath"
	"runtime"
)

// infoKeyWidth aligns the key/value rows of `flowlyt info`.
const infoKeyWidth = 14

// Info prints the branded banner and build, platform and installation facts
// about the running binary.
func Info(opts DiagnosticsOptions) error {
	t := opts.terminal()
	PrintBanner(t, opts.Version, opts.Commit)

	env, err := loadEnvironment(opts.GOOS)
	if err != nil {
		t.ErrorMsg(err.Error())
		return err
	}

	exe, err := opts.executable()
	if err != nil {
		t.ErrorMsg(err.Error())
		return err
	}
	if resolved, resolveErr := filepath.EvalSymlinks(exe); resolveErr == nil {
		exe = resolved
	}

	goos, goarch := opts.platform()
	t.KeyValue("Version", displayVersion(opts.Version), infoKeyWidth)
	t.KeyValue("Commit", displayCommit(opts.Commit), infoKeyWidth)
	if opts.BuildDate != "" {
		t.KeyValue("Build date", opts.BuildDate, infoKeyWidth)
	}
	t.KeyValue("Go version", runtime.Version(), infoKeyWidth)
	t.KeyValue("OS/Arch", fmt.Sprintf("%s/%s", goos, goarch), infoKeyWidth)
	t.KeyValue("Executable", exe, infoKeyWidth)

	sum, err := fileSHA256(exe)
	if err != nil {
		sum = "unavailable: " + err.Error()
	}
	t.KeyValue("SHA-256", sum, infoKeyWidth)
	t.KeyValue("Config dir", opts.userConfigDir(env.home), infoKeyWidth)
	t.KeyValue("Homebrew", yesNo(isHomebrewPath(exe)), infoKeyWidth)
	return nil
}

// yesNo renders a boolean as a human-readable word.
func yesNo(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}
