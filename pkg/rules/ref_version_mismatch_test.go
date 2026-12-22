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

package rules

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/harekrishnarai/flowlyt/v2/pkg/parser"
)

type actionTransport struct {
	mu    sync.Mutex
	calls map[string]int
}

func (tr *actionTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	tr.mu.Lock()
	tr.calls[req.URL.Path]++
	tr.mu.Unlock()
	status := http.StatusOK
	var body string
	switch req.URL.Path {
	case "/repos/demo/tool":
		body = `{"archived":true}`
	case "/repos/demo/tool/releases/latest":
		body = `{"tag_name":"v3.0.0"}`
	case "/repos/demo/tool/commits/v2.0.0":
		status, body = http.StatusNotFound, `{"message":"Not Found"}`
	case "/repos/demo/tool/commits/2.0.0":
		body = strings.Repeat("b", 40)
	default:
		return nil, fmt.Errorf("unexpected request %s", req.URL.Path)
	}
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
}

func TestActionMetadataPerScan(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	tr := &actionTransport{calls: make(map[string]int)}
	original := http.DefaultTransport
	http.DefaultTransport = tr
	t.Cleanup(func() { http.DefaultTransport = original })
	wf := parser.WorkflowFile{Content: []byte(`jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: demo/tool@v1
      - uses: demo/tool/sub@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v2.0.0
`)}
	if err := parser.ParseWorkflowYAML(&wf); err != nil {
		t.Fatal(err)
	}
	for scan := 1; scan <= 2; scan++ {
		var workers sync.WaitGroup
		for _, rule := range StandardRules() {
			want := map[string]int{"ARCHIVED_ACTION_SOURCE": 2, "STALE_ACTION_REFS": 1, "REF_VERSION_MISMATCH": 1}[rule.ID]
			if want == 0 {
				continue
			}
			for _, path := range []string{"a.yml", "b.yml"} {
				workers.Go(func() {
					file := wf
					file.Path = path
					findings := rule.Check(file)
					if len(findings) != want {
						t.Errorf("%s: %s: %v", path, rule.ID, findings)
					}
					for _, finding := range findings {
						if finding.FilePath != path || finding.LineNumber == 0 || finding.RuleID != rule.ID {
							t.Errorf("wrong attribution %+v", finding)
						}
					}
				})
			}
		}
		workers.Wait()
		if len(tr.calls) != 4 {
			t.Fatalf("unexpected calls: %v", tr.calls)
		}
		for path, n := range tr.calls {
			if n != scan {
				t.Errorf("%s: got %d requests after %d scans", path, n, scan)
			}
		}
	}
}

func TestExtractRefVersionClaims_BasicPinWithComment(t *testing.T) {
	content := []byte(`name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v5.0.0
`)

	claims := extractRefVersionClaims(content)
	if len(claims) != 1 {
		t.Fatalf("expected 1 claim, got %d", len(claims))
	}

	claim := claims[0]
	if claim.action != "actions/checkout" {
		t.Errorf("action = %q, want actions/checkout", claim.action)
	}
	if claim.sha != "11bd71901bbe5b1630ceea73d27597364c9af683" {
		t.Errorf("sha = %q, unexpected", claim.sha)
	}
	if claim.claimedTag != "v5.0.0" {
		t.Errorf("claimedTag = %q, want v5.0.0", claim.claimedTag)
	}
	if claim.lineNumber != 7 {
		t.Errorf("lineNumber = %d, want 7", claim.lineNumber)
	}
}

// A pin without a version comment makes no verifiable claim.
func TestExtractRefVersionClaims_NoComment(t *testing.T) {
	content := []byte(`      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
`)

	if claims := extractRefVersionClaims(content); len(claims) != 0 {
		t.Fatalf("expected 0 claims for uncommented pin, got %d", len(claims))
	}
}

// Free-form comments assert nothing about a version and must be ignored.
func TestExtractRefVersionClaims_NonVersionComment(t *testing.T) {
	content := []byte(`      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # pinned-to-fork
`)

	if claims := extractRefVersionClaims(content); len(claims) != 0 {
		t.Fatalf("expected 0 claims for non-version comment, got %d", len(claims))
	}
}

// Tag-pinned (non-SHA) references are the concern of the unpinned-action rule.
func TestExtractRefVersionClaims_TagPinIgnored(t *testing.T) {
	content := []byte(`      - uses: actions/checkout@v4 # v4
`)

	if claims := extractRefVersionClaims(content); len(claims) != 0 {
		t.Fatalf("expected 0 claims for tag-pinned action, got %d", len(claims))
	}
}

func TestExtractRefVersionClaims_SubdirectoryAction(t *testing.T) {
	content := []byte(`      - uses: github/codeql-action/init@1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e # v3.1.0
`)

	claims := extractRefVersionClaims(content)
	if len(claims) != 1 {
		t.Fatalf("expected 1 claim, got %d", len(claims))
	}
	if claims[0].action != "github/codeql-action/init" {
		t.Errorf("action = %q, want github/codeql-action/init", claims[0].action)
	}

	owner, repo, ok := splitActionOwnerRepo(claims[0].action)
	if !ok || owner != "github" || repo != "codeql-action" {
		t.Errorf("splitActionOwnerRepo = (%q, %q, %v), want (github, codeql-action, true)", owner, repo, ok)
	}
}

func TestExtractRefVersionClaims_MultipleClaims(t *testing.T) {
	content := []byte(`jobs:
  build:
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v5.0.0
      - uses: actions/setup-go@0aaccfd150d50ccaeb58ebd88d36e91967a5f35b # v5.1.0
`)

	claims := extractRefVersionClaims(content)
	if len(claims) != 2 {
		t.Fatalf("expected 2 claims, got %d", len(claims))
	}
	if claims[0].lineNumber != 4 || claims[1].lineNumber != 5 {
		t.Errorf("line numbers = %d, %d; want 4, 5", claims[0].lineNumber, claims[1].lineNumber)
	}
}

// Bare major-version comments such as "# v4" are a common convention.
func TestExtractRefVersionClaims_MajorOnlyComment(t *testing.T) {
	content := []byte(`      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4
`)

	claims := extractRefVersionClaims(content)
	if len(claims) != 1 {
		t.Fatalf("expected 1 claim for major-only comment, got %d", len(claims))
	}
	if claims[0].claimedTag != "v4" {
		t.Errorf("claimedTag = %q, want v4", claims[0].claimedTag)
	}
}

// Repositories disagree on the leading "v", so both spellings are attempted.
func TestCandidateTagNames(t *testing.T) {
	tests := []struct {
		input string
		want  []string
	}{
		{"v1.2.3", []string{"v1.2.3", "1.2.3"}},
		{"1.2.3", []string{"v1.2.3", "1.2.3"}},
	}

	for _, tt := range tests {
		got := candidateTagNames(tt.input)
		if len(got) != len(tt.want) {
			t.Fatalf("candidateTagNames(%q) length = %d, want %d", tt.input, len(got), len(tt.want))
		}
		for i := range got {
			if got[i] != tt.want[i] {
				t.Errorf("candidateTagNames(%q)[%d] = %q, want %q", tt.input, i, got[i], tt.want[i])
			}
		}
	}
}

func TestShortSHA(t *testing.T) {
	if got := shortSHA("11bd71901bbe5b1630ceea73d27597364c9af683"); got != "11bd71901bbe" {
		t.Errorf("shortSHA = %q, want 11bd71901bbe", got)
	}
	if got := shortSHA("abc"); got != "abc" {
		t.Errorf("shortSHA of short input = %q, want abc", got)
	}
}

// A workflow containing no SHA pins must return early without any network calls.
func TestCheckRefVersionMismatch_NoClaimsReturnsEarly(t *testing.T) {
	wf := parser.WorkflowFile{
		Path: "test.yml",
		Name: "test.yml",
		Content: []byte(`name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: make build
`),
	}

	if findings := CheckRefVersionMismatch(wf); len(findings) != 0 {
		t.Fatalf("expected no findings when no SHA pins carry version comments, got %d", len(findings))
	}
}
