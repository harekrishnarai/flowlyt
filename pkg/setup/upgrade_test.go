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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// releaseServer serves a latest-release response, one binary asset and
// checksums.txt. badChecksum publishes a deliberately wrong digest.
func releaseServer(t *testing.T, tag string, binary []byte, badChecksum bool) *httptest.Server {
	t.Helper()
	var server *httptest.Server
	assetName := "flowlyt-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}
	sum := sha256.Sum256(binary)
	checksum := hex.EncodeToString(sum[:])
	if badChecksum {
		checksum = strings.Repeat("0", 64)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") == "" {
			t.Error("release request has no User-Agent")
		}
		writeJSON(t, w, map[string]any{
			"tag_name": tag,
			"assets": []map[string]string{
				{"name": assetName, "browser_download_url": server.URL + "/" + assetName},
				{"name": "checksums.txt", "browser_download_url": server.URL + "/checksums.txt"},
			},
		})
	})
	mux.HandleFunc("/"+assetName, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(binary)
	})
	mux.HandleFunc("/checksums.txt", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, "%s  %s\n", checksum, assetName)
	})
	server = httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server
}

// writeJSON encodes v, failing the test on error.
func writeJSON(t *testing.T, w http.ResponseWriter, v any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Errorf("encode response: %v", err)
	}
}

// testExecutable creates a stand-in Flowlyt binary.
func testExecutable(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "flowlyt")
	if err := os.WriteFile(path, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// testUpgradeOptions returns options wired to a local server and executable.
func testUpgradeOptions(exe, apiURL string) (UpgradeOptions, *bytes.Buffer, *bytes.Buffer) {
	var out, errOut bytes.Buffer
	return UpgradeOptions{
		Yes:        true,
		Version:    "2.3.1",
		Commit:     "5b2b49d",
		Out:        &out,
		Err:        &errOut,
		In:         strings.NewReader(""),
		APIURL:     apiURL + "/releases/latest",
		HTTPClient: &http.Client{},
		GOOS:       runtime.GOOS,
		GOARCH:     runtime.GOARCH,
		Executable: exe,
	}, &out, &errOut
}

func TestUpgradeInstallsVerifiedBinary(t *testing.T) {
	newBinary := []byte("new-binary")
	server := releaseServer(t, "v9.9.9", newBinary, false)
	exe := testExecutable(t)

	opts, out, errOut := testUpgradeOptions(exe, server.URL)
	if err := Upgrade(context.Background(), opts); err != nil {
		t.Fatalf("Upgrade: %v\n%s", err, errOut)
	}

	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, newBinary) {
		t.Errorf("binary = %q, want %q", data, newBinary)
	}
	info, err := os.Stat(exe)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Errorf("mode = %v, want 0755", info.Mode().Perm())
	}
	realExe, err := filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"From Hare Krishna Rai (github.com/harekrishnarai)",
		"Upgraded Flowlyt",
		"Installed to: " + realExe,
		"Version: v9.9.9",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output missing %q:\n%s", want, out.String())
		}
	}
	entries, err := os.ReadDir(filepath.Dir(exe))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("temporary files left behind: %v", entries)
	}
}

func TestUpgradeRejectsChecksumMismatch(t *testing.T) {
	server := releaseServer(t, "v9.9.9", []byte("new-binary"), true)
	exe := testExecutable(t)

	opts, _, errOut := testUpgradeOptions(exe, server.URL)
	err := Upgrade(context.Background(), opts)
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected a checksum error, got %v", err)
	}
	if !strings.Contains(errOut.String(), "Upgrade failed") {
		t.Errorf("missing failure status:\n%s", errOut.String())
	}

	data, readErr := os.ReadFile(exe)
	if readErr != nil || string(data) != "old-binary" {
		t.Errorf("binary was replaced despite a bad checksum: %q", data)
	}
	entries, readErr := os.ReadDir(filepath.Dir(exe))
	if readErr != nil {
		t.Fatal(readErr)
	}
	if len(entries) != 1 {
		t.Errorf("temporary files left behind: %v", entries)
	}
}

func TestUpgradeCheckMakesNoWrites(t *testing.T) {
	server := releaseServer(t, "v9.9.9", []byte("new-binary"), false)
	exe := testExecutable(t)

	opts, out, errOut := testUpgradeOptions(exe, server.URL)
	opts.Check = true
	if err := Upgrade(context.Background(), opts); err != nil {
		t.Fatalf("Upgrade --check: %v\n%s", err, errOut)
	}
	for _, want := range []string{"Update available", "Current: v2.3.1", "Latest:  v9.9.9", "Run: flowlyt upgrade"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output missing %q:\n%s", want, out.String())
		}
	}

	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "old-binary" {
		t.Errorf("--check modified the binary: %q", data)
	}
	entries, err := os.ReadDir(filepath.Dir(exe))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("--check left files behind: %v", entries)
	}
}

func TestUpgradeAlreadyUpToDate(t *testing.T) {
	server := releaseServer(t, "v2.3.1", []byte("new-binary"), false)
	exe := testExecutable(t)

	opts, out, errOut := testUpgradeOptions(exe, server.URL)
	if err := Upgrade(context.Background(), opts); err != nil {
		t.Fatalf("Upgrade: %v\n%s", err, errOut)
	}
	if !strings.Contains(out.String(), "Flowlyt is up to date") {
		t.Errorf("missing up-to-date status:\n%s", out.String())
	}
	data, err := os.ReadFile(exe)
	if err != nil || string(data) != "old-binary" {
		t.Errorf("binary changed: %q (%v)", data, err)
	}
}

func TestUpgradeRefusesHomebrew(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "Cellar", "flowlyt", "2.3.1", "bin", "flowlyt")
	if err := os.MkdirAll(filepath.Dir(exe), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, []byte("brew-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	requested := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested = true
		t.Errorf("unexpected request to %s", r.URL)
	}))
	defer server.Close()

	opts, out, errOut := testUpgradeOptions(exe, server.URL)
	if err := Upgrade(context.Background(), opts); err != nil {
		t.Fatalf("Upgrade should refuse without an error, got %v", err)
	}
	if requested {
		t.Error("Homebrew refusal still contacted the release API")
	}
	combined := out.String() + errOut.String()
	if !strings.Contains(combined, "brew upgrade harekrishnarai/flowlyt/flowlyt") {
		t.Errorf("missing Homebrew instruction:\n%s", combined)
	}

	data, err := os.ReadFile(exe)
	if err != nil || string(data) != "brew-binary" {
		t.Errorf("Homebrew binary changed: %q (%v)", data, err)
	}
}

func TestUpgradeConfirmationDeclined(t *testing.T) {
	server := releaseServer(t, "v9.9.9", []byte("new-binary"), false)
	exe := testExecutable(t)

	opts, out, errOut := testUpgradeOptions(exe, server.URL)
	opts.Yes = false
	opts.In = strings.NewReader("n\n")
	if err := Upgrade(context.Background(), opts); err != nil {
		t.Fatalf("Upgrade: %v\n%s", err, errOut)
	}
	if !strings.Contains(out.String(), "Upgrade canceled.") {
		t.Errorf("missing cancellation:\n%s", out.String())
	}
	data, err := os.ReadFile(exe)
	if err != nil || string(data) != "old-binary" {
		t.Errorf("declined upgrade changed the binary: %q (%v)", data, err)
	}
}

func TestParseVersion(t *testing.T) {
	tests := []struct {
		input string
		want  semver
		ok    bool
	}{
		{"2.3.1", semver{major: 2, minor: 3, patch: 1}, true},
		{"v2.3.1", semver{major: 2, minor: 3, patch: 1}, true},
		{"v2.3.1-rc.1", semver{major: 2, minor: 3, patch: 1, pre: "rc.1"}, true},
		{"2.3.1+build.5", semver{major: 2, minor: 3, patch: 1}, true},
		{"", semver{}, false},
		{"dev", semver{}, false},
		{"1.2.3.4", semver{}, false},
	}
	for _, tc := range tests {
		got, ok := parseVersion(tc.input)
		if ok != tc.ok || got != tc.want {
			t.Errorf("parseVersion(%q) = %+v, %v; want %+v, %v", tc.input, got, ok, tc.want, tc.ok)
		}
	}
}

func TestSemverCompare(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"2.3.1", "2.3.1", 0},
		{"2.3.0", "2.3.1", -1},
		{"2.4.0", "2.3.9", 1},
		{"v10.0.0", "9.9.9", 1},
		{"2.3.1-rc.1", "2.3.1", -1},
		{"2.3.1", "2.3.1-rc.1", 1},
	}
	for _, tc := range tests {
		a, okA := parseVersion(tc.a)
		b, okB := parseVersion(tc.b)
		if !okA || !okB {
			t.Fatalf("failed to parse %q or %q", tc.a, tc.b)
		}
		if got := a.compare(b); got != tc.want {
			t.Errorf("compare(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}
