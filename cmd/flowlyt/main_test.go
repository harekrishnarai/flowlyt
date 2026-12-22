package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urfave/cli/v2"

	"github.com/harekrishnarai/flowlyt/v2/pkg/constants"
	"github.com/harekrishnarai/flowlyt/v2/pkg/organization"
	"github.com/harekrishnarai/flowlyt/v2/pkg/report"
	"github.com/harekrishnarai/flowlyt/v2/pkg/rules"
	"github.com/harekrishnarai/flowlyt/v2/pkg/suppress"
)

func TestGitLabWorkflowInputs(t *testing.T) {
	const repo = "../../test/sample-repo"
	const path = repo + "/.gitlab-ci.yml"
	input, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	original := os.Stdin
	os.Stdin = input
	defer func() { os.Stdin = original }()
	for _, source := range []string{"", path, "-"} {
		files, err := findWorkflowFiles(source, repo, constants.PlatformGitLab)
		if err != nil || len(files) != 1 {
			t.Fatalf("source %q: %v, %d files", source, err, len(files))
		}
		if source == "-" && files[0].Path != "stdin.yml" {
			t.Errorf("stdin path: %s", files[0].Path)
		}
		jobs := files[0].Workflow.Jobs
		if len(jobs) != 4 || len(jobs["deploy_job"].Steps) == 0 || jobs["deploy_job"].ContinueOnError != false {
			t.Errorf("source %q: incorrect deploy job: %+v", source, jobs["deploy_job"])
		}
	}
}

// Serve the GitHub API responses locally, including a repository-level 404
// that must not be mistaken for an organization discovery failure.
type orgTransport struct{}

func (orgTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	status := http.StatusOK
	var body string
	switch req.URL.Path {
	case "/orgs/acme/repos":
		body = `[
			{"name":"ok","full_name":"acme/ok","clone_url":"https://github.com/acme/ok.git"},
			{"name":"denied","full_name":"acme/denied","clone_url":"https://github.com/acme/denied.git"},
			{"name":"mixed","full_name":"acme/mixed","clone_url":"https://github.com/acme/mixed.git"}
		]`
	case "/repos/acme/denied/contents/.github/workflows":
		status, body = http.StatusNotFound, `{"message":"Not Found"}`
	case "/repos/acme/ok/contents/.github/workflows":
		body = `[{"type":"file","name":"ci.yml","path":".github/workflows/ci.yml"}]`
	case "/repos/acme/mixed/contents/.github/workflows":
		body = `[{"type":"file","name":"ci.yml","path":".github/workflows/ci.yml"},
			{"type":"file","name":"bad.yml","path":".github/workflows/bad.yml"}]`
	case "/repos/acme/mixed/contents/.github/workflows/bad.yml":
		body = `{"type":"file","content":"jobs: ["}`
	case "/repos/acme/ok/contents/.github/workflows/ci.yml", "/repos/acme/mixed/contents/.github/workflows/ci.yml":
		body = `{"type":"file","content":"on: pull_request_target\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: echo ${{ github.event.pull_request.title }}"}`
	default:
		return nil, fmt.Errorf("unexpected request: %s", req.URL.Path)
	}
	return &http.Response{StatusCode: status, Request: req, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func TestAnalyzeOrgCoverage(t *testing.T) {
	original := http.DefaultTransport
	http.DefaultTransport = orgTransport{}
	t.Cleanup(func() { http.DefaultTransport = original })
	t.Setenv("HOME", t.TempDir())

	for _, tc := range []struct {
		filter            string
		analyzed, skipped int
		wantError         string
		summaryOnly       bool
	}{
		{"none", 0, 0, "no repositories matched", false},
		{"denied", 0, 1, "acme/denied", false},
		{"ok|denied", 1, 1, "1/2 repositories analyzed", false},
		{"mixed", 0, 1, "bad.yml", false},
		{"ok|denied", 1, 1, "acme/denied", true},
		{"ok", 1, 0, "", false},
	} {
		t.Run(tc.filter, func(t *testing.T) {
			flags := flag.NewFlagSet("analyze-org", flag.ContinueOnError)
			flags.String("organization", "acme", "")
			flags.String("token", "test", "")
			flags.String("repo-filter", tc.filter, "")
			flags.Bool("include-public", true, "")
			flags.Bool("no-progress", true, "")
			flags.Bool("summary-only", tc.summaryOnly, "")
			path := filepath.Join(t.TempDir(), "org.json")
			err := analyzeOrganization(cli.NewContext(cli.NewApp(), flags, nil), "json", path)
			if tc.wantError == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "incomplete") || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("expected incomplete scan with %q, got %v", tc.wantError, err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var doc report.ScanResultReport
			if err := json.Unmarshal(data, &doc); err != nil {
				t.Fatal(err)
			}
			want := report.OrganizationCoverage{
				AnalyzedRepositories: tc.analyzed, SkippedRepositories: tc.skipped,
				TotalRepositories: tc.analyzed + tc.skipped, Complete: tc.wantError == "", SummaryOnly: tc.summaryOnly,
			}
			if doc.OrganizationCoverage == nil || *doc.OrganizationCoverage != want {
				t.Fatalf("coverage = %+v, want %+v", doc.OrganizationCoverage, want)
			}
			wantFindings := tc.analyzed > 0 || tc.filter == "mixed"
			if (doc.Summary.Total > 0) != wantFindings || (len(doc.Findings) > 0) != (wantFindings && !tc.summaryOnly) {
				t.Errorf("summary total %d, emitted %d findings", doc.Summary.Total, len(doc.Findings))
			}
		})
	}
}

func TestIncompleteOrganizationFormats(t *testing.T) {
	result := &organization.OrganizationResult{Organization: "acme", TotalRepositories: 1, SkippedRepositories: 1}
	for _, format := range []string{"jsonl", "sarif", "markdown", "cli"} {
		t.Run(format, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "org."+format)
			if err := generateOrganizationReport(result, format, path, true); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			switch format {
			case "cli", "markdown":
				text := strings.ToLower(string(data))
				if !strings.Contains(text, "incomplete") || !strings.Contains(text, "0/1") || strings.Contains(text, "no security issues") {
					t.Errorf("misleading report: %s", data)
				}
			case "jsonl":
				var record report.JSONLSummary
				if err := json.Unmarshal(data, &record); err != nil || record.OrganizationCoverage == nil || record.OrganizationCoverage.SkippedRepositories != 1 {
					t.Errorf("missing coverage in summary: %s", data)
				}
			case "sarif":
				var doc struct {
					Runs []struct {
						Invocations []struct{ ExecutionSuccessful *bool }
						Properties  struct{ OrganizationCoverage *report.OrganizationCoverage }
					}
				}
				if err := json.Unmarshal(data, &doc); err != nil {
					t.Fatal(err)
				}
				run := doc.Runs[0]
				success := run.Invocations[0].ExecutionSuccessful
				if success == nil || *success || run.Properties.OrganizationCoverage == nil || run.Properties.OrganizationCoverage.Complete {
					t.Errorf("misleading SARIF invocation: %s", data)
				}
			}
		})
	}
}

// captureStdout runs fn with os.Stdout redirected to a pipe.
func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	runErr := fn()
	_ = w.Close()
	os.Stdout = old
	data, readErr := io.ReadAll(r)
	if readErr != nil {
		t.Fatal(readErr)
	}
	return string(data), runErr
}

// setupTestContext builds a cli.Context carrying the setup flags.
func setupTestContext(t *testing.T, app *cli.App, args ...string) *cli.Context {
	t.Helper()
	flags := flag.NewFlagSet("setup", flag.ContinueOnError)
	flags.Bool("skill", false, "")
	flags.Bool("mcp", false, "")
	flags.Bool("upgrade", false, "")
	flags.Bool("dry-run", false, "")
	flags.Bool("yes", false, "")
	var clients cli.StringSlice
	flags.Var(&clients, "client", "")
	if err := flags.Parse(args); err != nil {
		t.Fatal(err)
	}
	ctx := cli.NewContext(app, flags, nil)
	ctx.Context = context.Background()
	return ctx
}

// The branded banner belongs to setup and upgrade only.
func TestSetupCommandPrintsBanner(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var out, errOut bytes.Buffer
	app := &cli.App{Writer: &out, ErrWriter: &errOut, Reader: strings.NewReader("")}

	if err := setupAction(setupTestContext(t, app, "--dry-run")); err != nil {
		t.Fatalf("setup: %v\n%s", err, errOut.String())
	}
	for _, want := range []string{
		"From Hare Krishna Rai (github.com/harekrishnarai)",
		"version: ",
		"commit: ",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("setup output missing %q:\n%s", want, out.String())
		}
	}
}

// mcp speaks JSON-RPC on stdout, so no banner may ever appear there.
func TestMCPCommandHasNoBanner(t *testing.T) {
	oldStdin := os.Stdin
	empty, emptyWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = emptyWriter.Close()
	os.Stdin = empty
	defer func() {
		os.Stdin = oldStdin
		_ = empty.Close()
	}()

	output, err := captureStdout(t, func() error {
		ctx := cli.NewContext(cli.NewApp(), flag.NewFlagSet("mcp", flag.ContinueOnError), nil)
		ctx.Context = context.Background()
		return mcpAction(ctx)
	})
	if err != nil {
		t.Fatal(err)
	}
	if output != "" {
		t.Errorf("mcp wrote %q to stdout, want nothing", output)
	}
}

// --help is documentation, not a branded command; the banner stays off it.
func TestHelpHasNoBanner(t *testing.T) {
	var out bytes.Buffer
	app := &cli.App{
		Name:   "flowlyt",
		Writer: &out,
		Commands: []*cli.Command{
			{Name: "scan", Usage: "scan"},
			{Name: "mcp", Usage: "mcp"},
		},
	}
	if err := app.Run([]string{"flowlyt", "--help"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "From Hare Krishna Rai") || strings.Contains(out.String(), "FLOWLYT") {
		t.Errorf("help printed the banner:\n%s", out.String())
	}
}

// scan reports are machine-readable; the banner must stay off that path.
func TestScanCommandHasNoBanner(t *testing.T) {
	flags := flag.NewFlagSet("scan", flag.ContinueOnError)
	flags.String("platform", "github", "")
	flags.String("repo", "", "")
	flags.String("url", "", "")
	flags.String("workflow", "", "")
	flags.String("output", "cli", "")
	flags.String("output-file", "", "")
	flags.String("min-severity", "LOW", "")
	flags.String("fail-on", "", "")
	flags.Float64("entropy-threshold", 4.5, "")
	ctx := cli.NewContext(cli.NewApp(), flags, nil)
	ctx.Context = context.Background()

	output, err := captureStdout(t, func() error { return scanAction(ctx) })
	if err == nil {
		t.Fatal("expected an error for missing input")
	}
	if strings.Contains(output, "From Hare Krishna Rai") || strings.Contains(output, "FLOWLYT") {
		t.Errorf("scan printed the banner: %q", output)
	}
}

// TestApplyInlineIgnoresNoIgnores covers the --no-ignores flag wiring.
func TestApplyInlineIgnoresNoIgnores(t *testing.T) {
	finding := rules.Finding{RuleID: "RULE", FilePath: "workflow.yml", LineNumber: 2}
	findings := []rules.Finding{finding}
	sources := suppress.Sources{"workflow.yml": []byte("name: x\n# flowlyt: ignore[RULE]\n- run: echo hi\n")}

	kept, suppressed := applyInlineIgnores(findings, scanFilters{Sources: sources})
	if suppressed != 1 || len(kept) != 0 {
		t.Fatalf("default: kept=%d suppressed=%d, want 0/1", len(kept), suppressed)
	}

	kept, suppressed = applyInlineIgnores(findings, scanFilters{NoIgnores: true, Sources: sources})
	if suppressed != 0 || len(kept) != 1 {
		t.Fatalf("--no-ignores: kept=%d suppressed=%d, want 1/0", len(kept), suppressed)
	}
}

// Usage errors must never reach stdout: it carries machine-readable reports
// and, for `flowlyt mcp`, the JSON-RPC protocol stream.
func TestUsageErrorsStayOffStdout(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{name: "app", args: []string{"flowlyt", "--badflag"}},
		{name: "subcommand", args: []string{"flowlyt", "scan", "--badflag"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			app := &cli.App{
				Name:     "flowlyt",
				Writer:   &out,
				Commands: []*cli.Command{{Name: "scan", Action: func(*cli.Context) error { return nil }}},
			}
			installUsageErrorHandler(app)

			if err := app.Run(tt.args); err == nil {
				t.Fatal("expected an error for an unknown flag")
			}
			if out.Len() != 0 {
				t.Errorf("usage error wrote %q to stdout, want nothing", out.String())
			}
		})
	}
}
