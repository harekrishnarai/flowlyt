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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/harekrishnarai/flowlyt/v2/pkg/terminal"
)

// EnvConfigDirOverride names the environment variable that relocates
// Flowlyt's user configuration directory, as reported by `flowlyt info`.
const EnvConfigDirOverride = "PI_CONFIG_DIR"

// defaultConfigDirName is the configuration directory under $HOME.
const defaultConfigDirName = ".raven"

// onlineTimeout bounds the GitHub release lookup in `flowlyt doctor`.
const onlineTimeout = 5 * time.Second

// DiagnosticsOptions configures Info, Status and Doctor. The zero value is
// usable: it reads the real environment and writes to the process streams.
type DiagnosticsOptions struct {
	// Version, Commit and BuildDate describe the running build. Empty values
	// are reported as unknown.
	Version   string
	Commit    string
	BuildDate string

	Context context.Context

	Out io.Writer
	Err io.Writer

	// JSON selects machine output. Doctor and status never print the banner
	// in this mode.
	JSON bool
	// Offline skips the GitHub release check in doctor.
	Offline bool

	// Executable overrides the binary to inspect (tests).
	Executable string
	// GOOS, GOARCH, APIURL and HTTPClient are injectable for tests.
	GOOS       string
	GOARCH     string
	APIURL     string
	HTTPClient *http.Client
	// ConfigDir overrides the user configuration directory (tests).
	ConfigDir string
}

// terminal builds the styled writer for text output.
func (o DiagnosticsOptions) terminal() *terminal.Terminal {
	out := o.Out
	if out == nil {
		out = os.Stdout
	}
	errOut := o.Err
	if errOut == nil {
		errOut = os.Stderr
	}
	return terminal.New(out, errOut)
}

// context returns the caller's context or a background one.
func (o DiagnosticsOptions) context() context.Context {
	if o.Context != nil {
		return o.Context
	}
	return context.Background()
}

// executable resolves the binary under inspection.
func (o DiagnosticsOptions) executable() (string, error) {
	return executablePath(o.Executable)
}

// platform resolves the target OS and architecture.
func (o DiagnosticsOptions) platform() (goos, goarch string) {
	goos, goarch = o.GOOS, o.GOARCH
	if goos == "" {
		goos = runtime.GOOS
	}
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	return goos, goarch
}

// httpClient returns the injected client or one bounded by onlineTimeout.
func (o DiagnosticsOptions) httpClient() *http.Client {
	if o.HTTPClient != nil {
		return o.HTTPClient
	}
	return &http.Client{Timeout: onlineTimeout}
}

// releaseAPIURL returns the injected endpoint or the public one.
func (o DiagnosticsOptions) releaseAPIURL() string {
	if o.APIURL != "" {
		return o.APIURL
	}
	return ReleaseAPIURL
}

// userConfigDir resolves Flowlyt's configuration directory: an explicit
// override, then $PI_CONFIG_DIR, then $HOME/.raven.
func (o DiagnosticsOptions) userConfigDir(home string) string {
	if o.ConfigDir != "" {
		return o.ConfigDir
	}
	if dir := os.Getenv(EnvConfigDirOverride); dir != "" {
		return dir
	}
	return filepath.Join(home, defaultConfigDirName)
}

// fileSHA256 returns the lowercase hex SHA-256 of a file's contents.
func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// writeJSONReport emits an indented JSON document followed by a newline.
func writeJSONReport(w io.Writer, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	_, err = w.Write(append(data, '\n'))
	return err
}
