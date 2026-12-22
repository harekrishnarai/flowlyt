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
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/harekrishnarai/flowlyt/v2/pkg/terminal"
)

const (
	// ReleaseAPIURL is the GitHub endpoint for the latest Flowlyt release.
	ReleaseAPIURL = "https://api.github.com/repos/harekrishnarai/flowlyt/releases/latest"

	// maxMetadataBytes bounds release metadata and checksum downloads.
	maxMetadataBytes = 1 << 20
)

// UpgradeOptions configures Upgrade and runUpgrade.
type UpgradeOptions struct {
	// Check only reports whether a newer release exists.
	Check bool
	// Yes skips the confirmation prompt.
	Yes bool
	// Version and Commit are shown in the banner.
	Version string
	Commit  string
	Out     io.Writer
	Err     io.Writer
	In      io.Reader

	// APIURL, HTTPClient, GOOS, GOARCH and Executable are injectable for tests.
	APIURL     string
	HTTPClient *http.Client
	GOOS       string
	GOARCH     string
	Executable string
}

// Upgrade checks for and installs the latest Flowlyt release, printing the
// branded banner first.
func Upgrade(ctx context.Context, opts UpgradeOptions) error {
	return runUpgrade(ctx, opts, true)
}

// runUpgrade implements the upgrade command. withBanner is false when setup
// already printed the banner.
func runUpgrade(ctx context.Context, opts UpgradeOptions, withBanner bool) error {
	out := opts.Out
	if out == nil {
		out = os.Stdout
	}
	errOut := opts.Err
	if errOut == nil {
		errOut = os.Stderr
	}
	if opts.In == nil {
		opts.In = os.Stdin
	}

	t := terminal.New(out, errOut)
	if withBanner {
		PrintBanner(t, opts.Version, opts.Commit)
	}

	exe, err := executablePath(opts.Executable)
	if err != nil {
		t.ErrorMsg("Upgrade failed")
		t.Errorf("  %v\n", err)
		return err
	}
	// A Homebrew-installed binary is usually a symlink into the Cellar, so
	// resolve links before deciding who owns the file.
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}

	if isHomebrewPath(exe) {
		t.ErrorMsg("Upgrade skipped: Flowlyt is managed by Homebrew")
		t.Errorf("  Installation: %s\n", exe)
		t.Errorf("  Run: brew upgrade harekrishnarai/flowlyt/flowlyt\n")
		return nil
	}

	goos := opts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := opts.GOARCH
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	apiURL := opts.APIURL
	if apiURL == "" {
		apiURL = ReleaseAPIURL
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}

	u := &upgrader{
		apiURL:  apiURL,
		client:  client,
		version: opts.Version,
		goos:    goos,
		goarch:  goarch,
		exe:     exe,
		t:       t,
	}

	release, err := u.latestRelease(ctx)
	if err != nil {
		t.ErrorMsg("Could not check for updates")
		t.Errorf("  %v\n", err)
		return err
	}

	current, currentOK := parseVersion(opts.Version)
	latest, latestOK := parseVersion(release.TagName)
	if !latestOK {
		err := fmt.Errorf("release tag %q is not a valid version", release.TagName)
		t.ErrorMsg("Could not check for updates")
		t.Errorf("  %v\n", err)
		return err
	}

	if currentOK && current.compare(latest) >= 0 {
		t.Success("Flowlyt is up to date")
		t.Printf("  Version: %s\n", displayVersion(opts.Version))
		return nil
	}

	if opts.Check {
		t.Success("Update available")
		t.Printf("  Current: %s\n", currentVersionLabel(opts.Version, currentOK))
		t.Printf("  Latest:  %s\n", displayVersion(release.TagName))
		t.Printf("  Run: flowlyt upgrade\n")
		return nil
	}

	if !opts.Yes {
		ok, err := confirmUpgrade(opts.In, out, currentVersionLabel(opts.Version, currentOK), displayVersion(release.TagName))
		if err != nil {
			t.ErrorMsg("Upgrade canceled")
			t.Errorf("  %v\n", err)
			return err
		}
		if !ok {
			t.Info("Upgrade canceled.")
			return nil
		}
	}

	assetName := u.assetName()
	asset, ok := findAsset(release, assetName)
	if !ok {
		err := fmt.Errorf("release %s has no asset %q", release.TagName, assetName)
		t.ErrorMsg("Upgrade failed")
		t.Errorf("  %v\n", err)
		return err
	}
	checksums, err := u.downloadChecksums(ctx, release)
	if err != nil {
		t.ErrorMsg("Upgrade failed")
		t.Errorf("  %v\n", err)
		return err
	}
	if err := u.install(ctx, asset, checksums); err != nil {
		t.ErrorMsg("Upgrade failed")
		t.Errorf("  %v\n", err)
		return err
	}

	t.Success("Upgraded Flowlyt")
	t.Printf("  Installed to: %s\n", exe)
	t.Printf("  Version: %s\n", displayVersion(release.TagName))
	t.Printf("  Restart your shell to use the new binary.\n")
	return nil
}

// currentVersionLabel renders the running version, flagging unparseable
// development builds as unknown for comparison purposes.
func currentVersionLabel(version string, ok bool) string {
	if !ok {
		return "unknown"
	}
	return displayVersion(version)
}

// executablePath resolves the binary to inspect, preferring an explicit path.
func executablePath(explicit string) (string, error) {
	if explicit != "" {
		return filepath.Abs(explicit)
	}
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("cannot locate the flowlyt executable: %w", err)
	}
	return filepath.Abs(exe)
}

// isHomebrewPath reports whether path belongs to a Homebrew installation.
func isHomebrewPath(path string) bool {
	lower := strings.ToLower(path)
	return strings.Contains(lower, "/cellar/") || strings.Contains(lower, "/homebrew/")
}

// upgrader carries one upgrade's dependencies.
type upgrader struct {
	apiURL  string
	client  *http.Client
	version string
	goos    string
	goarch  string
	exe     string
	t       *terminal.Terminal
}

// releaseAsset is one downloadable file of a release.
type releaseAsset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
}

// releaseInfo is the subset of the GitHub release API Flowlyt needs.
type releaseInfo struct {
	TagName string         `json:"tag_name"`
	Assets  []releaseAsset `json:"assets"`
}

// latestRelease fetches and decodes the latest release metadata.
func (u *upgrader) latestRelease(ctx context.Context) (releaseInfo, error) {
	var release releaseInfo
	data, err := u.get(ctx, u.apiURL, maxMetadataBytes)
	if err != nil {
		return release, err
	}
	if err := json.Unmarshal(data, &release); err != nil {
		return release, fmt.Errorf("decode release metadata from %s: %w", u.apiURL, err)
	}
	if release.TagName == "" {
		return release, fmt.Errorf("release metadata from %s has no tag_name", u.apiURL)
	}
	return release, nil
}

// assetName is the release binary for the target platform.
func (u *upgrader) assetName() string {
	name := fmt.Sprintf("flowlyt-%s-%s", u.goos, u.goarch)
	if u.goos == "windows" {
		name += ".exe"
	}
	return name
}

// findAsset looks up a named release asset.
func findAsset(release releaseInfo, name string) (releaseAsset, bool) {
	for _, asset := range release.Assets {
		if asset.Name == name {
			return asset, true
		}
	}
	return releaseAsset{}, false
}

// downloadChecksums fetches checksums.txt for the release.
func (u *upgrader) downloadChecksums(ctx context.Context, release releaseInfo) ([]byte, error) {
	asset, ok := findAsset(release, "checksums.txt")
	if !ok {
		return nil, fmt.Errorf("release %s has no checksums.txt", release.TagName)
	}
	return u.get(ctx, asset.URL, maxMetadataBytes)
}

// install downloads asset, verifies its SHA-256 against checksums and swaps it
// into place atomically.
func (u *upgrader) install(ctx context.Context, asset releaseAsset, checksums []byte) error {
	expected, err := checksumFor(checksums, asset.Name)
	if err != nil {
		return err
	}

	resp, err := u.request(ctx, asset.URL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	dir := filepath.Dir(u.exe)
	tmp, err := os.CreateTemp(dir, ".flowlyt-upgrade-*")
	if err != nil {
		return fmt.Errorf("create temporary file beside %s: %w", u.exe, err)
	}
	tmpName := tmp.Name()
	installed := false
	defer func() {
		if !installed {
			_ = os.Remove(tmpName)
		}
	}()

	hash := sha256.New()
	written, err := io.Copy(io.MultiWriter(tmp, hash), resp.Body)
	if err != nil {
		_ = tmp.Close()
		return fmt.Errorf("download %s: %w", asset.Name, err)
	}
	if written == 0 {
		_ = tmp.Close()
		return fmt.Errorf("download %s: empty response", asset.Name)
	}
	actual := hex.EncodeToString(hash.Sum(nil))
	if !strings.EqualFold(actual, expected) {
		_ = tmp.Close()
		return fmt.Errorf("checksum mismatch for %s: expected %s, got %s", asset.Name, expected, actual)
	}

	if err := tmp.Chmod(fileMode(u.exe, 0o755)); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, u.exe); err != nil {
		return fmt.Errorf("replace %s: %w", u.exe, err)
	}
	installed = true
	return nil
}

// get fetches url and returns at most limit bytes.
func (u *upgrader) get(ctx context.Context, url string, limit int64) ([]byte, error) {
	resp, err := u.request(ctx, url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", url, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s: response exceeds %d bytes", url, limit)
	}
	return data, nil
}

// request performs an authenticated-by-header GET with a Flowlyt user agent.
func (u *upgrader) request(ctx context.Context, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "flowlyt/"+strings.TrimPrefix(displayVersion(u.version), "v"))
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := u.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return resp, nil
}

// checksumFor extracts the SHA-256 for name from a checksums.txt body.
func checksumFor(checksums []byte, name string) (string, error) {
	for _, line := range strings.Split(string(checksums), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		file := strings.TrimPrefix(fields[len(fields)-1], "*")
		if file != name {
			continue
		}
		sum := strings.ToLower(fields[0])
		if len(sum) != sha256.Size*2 {
			return "", fmt.Errorf("checksums.txt has an invalid SHA-256 for %s: %q", name, fields[0])
		}
		if _, err := hex.DecodeString(sum); err != nil {
			return "", fmt.Errorf("checksums.txt has an invalid SHA-256 for %s: %w", name, err)
		}
		return sum, nil
	}
	return "", fmt.Errorf("checksums.txt has no entry for %s", name)
}

// confirmUpgrade asks the user before replacing the binary.
func confirmUpgrade(in io.Reader, out io.Writer, current, latest string) (bool, error) {
	fmt.Fprintf(out, "Upgrade Flowlyt %s → %s? [y/N] ", current, latest)
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !stderrors.Is(err, io.EOF) {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	default:
		return false, nil
	}
}

// semver is a minimal semantic version: numeric core plus prerelease.
type semver struct {
	major, minor, patch int
	pre                 string
}

// parseVersion parses "v2.3.1", "2.3.1-rc.1" and similar tags. Build metadata
// is ignored.
func parseVersion(value string) (semver, bool) {
	value = strings.TrimSpace(value)
	value = strings.TrimPrefix(value, "v")
	if i := strings.IndexByte(value, '+'); i >= 0 {
		value = value[:i]
	}
	pre := ""
	if i := strings.IndexByte(value, '-'); i >= 0 {
		pre = value[i+1:]
		value = value[:i]
	}
	if value == "" {
		return semver{}, false
	}
	parts := strings.Split(value, ".")
	if len(parts) > 3 {
		return semver{}, false
	}
	numbers := make([]int, 3)
	for i, part := range parts {
		if part == "" {
			return semver{}, false
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return semver{}, false
		}
		numbers[i] = n
	}
	return semver{major: numbers[0], minor: numbers[1], patch: numbers[2], pre: pre}, true
}

// compare orders versions like semver.Compare: a release outranks its
// prereleases, and prerelease identifiers compare as strings.
func (v semver) compare(other semver) int {
	for _, pair := range [][2]int{
		{v.major, other.major},
		{v.minor, other.minor},
		{v.patch, other.patch},
	} {
		switch {
		case pair[0] < pair[1]:
			return -1
		case pair[0] > pair[1]:
			return 1
		}
	}
	switch {
	case v.pre == other.pre:
		return 0
	case v.pre == "":
		return 1
	case other.pre == "":
		return -1
	case v.pre < other.pre:
		return -1
	default:
		return 1
	}
}
