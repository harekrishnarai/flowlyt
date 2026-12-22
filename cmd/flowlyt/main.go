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

package main

import (
	"context"
	stderrors "errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/urfave/cli/v2"

	"github.com/harekrishnarai/flowlyt/v2/pkg/agentconfig"
	"github.com/harekrishnarai/flowlyt/v2/pkg/ai"
	"github.com/harekrishnarai/flowlyt/v2/pkg/analysis/astutil"
	"github.com/harekrishnarai/flowlyt/v2/pkg/baseline"
	"github.com/harekrishnarai/flowlyt/v2/pkg/concurrent"
	"github.com/harekrishnarai/flowlyt/v2/pkg/config"
	"github.com/harekrishnarai/flowlyt/v2/pkg/constants"
	"github.com/harekrishnarai/flowlyt/v2/pkg/dependabot"
	"github.com/harekrishnarai/flowlyt/v2/pkg/errors"
	"github.com/harekrishnarai/flowlyt/v2/pkg/github"
	"github.com/harekrishnarai/flowlyt/v2/pkg/gitlab"
	"github.com/harekrishnarai/flowlyt/v2/pkg/linenum"
	"github.com/harekrishnarai/flowlyt/v2/pkg/mcp"
	"github.com/harekrishnarai/flowlyt/v2/pkg/organization"
	"github.com/harekrishnarai/flowlyt/v2/pkg/parser"
	"github.com/harekrishnarai/flowlyt/v2/pkg/policies"
	"github.com/harekrishnarai/flowlyt/v2/pkg/report"
	"github.com/harekrishnarai/flowlyt/v2/pkg/rules"
	"github.com/harekrishnarai/flowlyt/v2/pkg/setup"
	"github.com/harekrishnarai/flowlyt/v2/pkg/suppress"
	"github.com/harekrishnarai/flowlyt/v2/pkg/taint"
	"github.com/harekrishnarai/flowlyt/v2/pkg/terminal"
	"github.com/harekrishnarai/flowlyt/v2/pkg/validation"
)

var version = constants.AppVersion

// commit is the short VCS revision, overridable with
// -ldflags "-X main.commit=<sha>". Source builds fall back to the revision the
// Go toolchain embeds.
var commit = "unknown"

// buildDate is the optional build timestamp, overridable with
// -ldflags "-X main.buildDate=<date>". Source builds fall back to the VCS time
// the Go toolchain embeds.
var buildDate = ""

// exitCodeError lets a command request a specific process exit code without
// being treated as an application error.
type exitCodeError struct {
	code int
}

func (e *exitCodeError) Error() string {
	return fmt.Sprintf("exit code %d", e.code)
}

// usageError suppresses urfave/cli's default behavior of printing a usage
// error and the full help text to App.Writer (stdout), which corrupts
// machine-readable output and the MCP protocol stream. Returning the error
// lets main report it once on stderr.
func usageError(_ *cli.Context, err error, _ bool) error { return err }

// installUsageErrorHandler applies usageError to the app and its subcommands
// (subcommands do not inherit the app-level hook).
func installUsageErrorHandler(app *cli.App) {
	app.OnUsageError = usageError
	for _, command := range app.Commands {
		command.OnUsageError = usageError
	}
}

func main() {
	exitCode := 0
	// Catch panics during CLI setup and provide user-friendly error messages
	defer func() {
		if r := recover(); r != nil {
			if strings.Contains(fmt.Sprintf("%v", r), "flag redefined") {
				fmt.Fprintf(os.Stderr, "flowlyt: error: CLI configuration error: duplicate flag definition detected\n")
				fmt.Fprintf(os.Stderr, "This is a bug in Flowlyt. Please report this issue at:\n")
				fmt.Fprintf(os.Stderr, "https://github.com/harekrishnarai/flowlyt/issues\n\n")
				fmt.Fprintf(os.Stderr, "Error details: %v\n", r)
			} else {
				fmt.Fprintf(os.Stderr, "flowlyt: error: %v\n", r)
				fmt.Fprintf(os.Stderr, "Please report this issue at: https://github.com/harekrishnarai/flowlyt/issues\n")
			}
			os.Exit(1)
		}
		os.Exit(exitCode)
	}()

	// A broken pipe (e.g. `flowlyt scan ... | head`) is a normal end of output,
	// not a crash. Ignoring SIGPIPE lets the write return EPIPE so the command
	// can unwind and run its deferred cleanup.
	signal.Ignore(syscall.SIGPIPE)

	// Canceling on interrupt lets in-flight scans stop, return, and run their
	// deferred temporary-directory cleanup before the process exits.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Keep redirected --version byte-for-byte compatible with release tooling.
	if terminal.IsTerminalWriter(os.Stdout) {
		help := cli.HelpPrinter
		cli.HelpPrinter = func(w io.Writer, template string, data any) {
			setup.PrintBanner(terminal.New(w, os.Stderr), version, currentCommit())
			help(w, template, data)
		}
		cli.VersionPrinter = func(c *cli.Context) {
			setup.PrintBanner(terminal.New(c.App.Writer, c.App.ErrWriter), version, currentCommit())
		}
	}

	if err := runCLI(ctx, os.Args); err != nil {
		var exitErr *exitCodeError
		switch {
		case stderrors.As(err, &exitErr):
			// A non-zero exit requested by a flag (e.g. --fail-on) is not an
			// application failure, so it is reported through the exit code only.
			exitCode = exitErr.code
		case stderrors.Is(err, context.Canceled):
			// Interrupted: cleanup has already run, report the conventional code.
			exitCode = 130
		case stderrors.Is(err, syscall.EPIPE):
			// The consumer closed the pipe; nothing left to report.
			exitCode = 0
		default:
			var flowlytErr *errors.FlowlytError
			if stderrors.As(err, &flowlytErr) {
				fmt.Fprintf(os.Stderr, "%s\n", flowlytErr.UserFriendlyMessage())
			} else {
				fmt.Fprintf(os.Stderr, "flowlyt: error: %v\n", err)
			}
			exitCode = 1
		}
	}
}

func runCLI(ctx context.Context, args []string) error {
	// urfave stops at the first positional. Keep flags after `scan .` active,
	// especially --fail-on and machine output options.
	var directory string
	if len(args) > 3 && (args[1] == "scan" || args[1] == "s") && !strings.HasPrefix(args[2], "-") {
		directory = args[2]
		if directory == "" {
			return errors.ErrNoInputSpecified()
		}
		args = append(args[:2:2], args[3:]...)
	}

	app := &cli.App{
		Name:        constants.AppName,
		Version:     version,
		Usage:       constants.AppUsage,
		Authors:     []*cli.Author{{Name: "Hare Krishna Rai"}},
		Description: "Run 'flowlyt scan .' to scan this repository. Use 'flowlyt scan --help' for all scan flags, including --output, --fail-on, --baseline and --max-workers.",
		Commands: []*cli.Command{
			{
				Name:      "scan",
				Aliases:   []string{"s"},
				Usage:     "Scan a repository or workflow for security issues",
				ArgsUsage: "[directory]",
				Description: "Defaults to the current directory. Choose one directory, --repo, --url or --workflow.\n" +
					"Examples:\n  flowlyt scan . --fail-on HIGH\n  flowlyt scan --workflow - --output json",
				Flags: []cli.Flag{
					&cli.StringFlag{
						Name:    "config",
						Aliases: []string{"c"},
						Usage:   "Path to configuration file (default: auto-discover .flowlyt.yml)",
					},
					&cli.StringFlag{
						Name:    "platform",
						Aliases: []string{"pl"},
						Usage:   "CI/CD platform (github, gitlab)",
						Value:   constants.DefaultPlatform,
					},
					&cli.StringFlag{
						Name:    "repo",
						Aliases: []string{"r"},
						Usage:   "Local repository path to scan",
					},
					&cli.StringFlag{
						Name:    "url",
						Aliases: []string{"u"},
						Usage:   "Repository URL to scan (GitHub or GitLab)",
					},
					&cli.StringFlag{
						Name:    "workflow",
						Aliases: []string{"w"},
						Usage:   "Workflow file to scan, or - for stdin",
					},
					&cli.StringFlag{
						Name:    "github-token",
						Usage:   "GitHub personal access token for remote scans (overrides GITHUB_TOKEN)",
						EnvVars: []string{"GITHUB_TOKEN"},
					},
					&cli.StringFlag{
						Name:    "gitlab-token",
						Usage:   "GitLab personal access token for remote scans (overrides GITLAB_TOKEN)",
						EnvVars: []string{"GITLAB_TOKEN"},
					},
					&cli.StringFlag{
						Name:    "output",
						Aliases: []string{"o"},
						Usage:   "Output format (cli, json, jsonl, markdown, sarif)",
						Value:   constants.DefaultOutputFormat,
					},
					&cli.StringFlag{
						Name:    "ref",
						Aliases: []string{"branch"},
						Usage:   "Git ref to scan: branch, tag, or commit SHA (also used for file links; auto-detects the default branch if not specified)",
						Value:   "",
					},
					&cli.StringFlag{
						Name:  "output-file",
						Usage: "Output file path (default: stdout)",
					},
					&cli.StringFlag{
						Name:    "min-severity",
						Aliases: []string{"severity"},
						Usage:   "Minimum severity level (info, low, medium, high, critical)",
						Value:   constants.DefaultMinSeverity,
					},
					&cli.StringFlag{
						Name:  "fail-on",
						Usage: "Exit with code 2 if any finding is at or above this severity (info, low, medium, high, critical)",
					},
					&cli.Float64Flag{
						Name:    "entropy-threshold",
						Aliases: []string{"entropy"},
						Usage:   "Legacy option: validated but not used for detection",
						Value:   constants.DefaultEntropyThreshold,
					},
					&cli.BoolFlag{
						Name:    "ignore-errors",
						Aliases: []string{"ie"},
						Usage:   "Legacy option: does not change error handling",
					},
					&cli.BoolFlag{
						Name:    "verbose",
						Aliases: []string{"v"},
						Usage:   "Enable verbose output",
					},
					&cli.IntFlag{
						Name:    "max-workers",
						Aliases: []string{"j"},
						Usage:   "Maximum number of concurrent workers (0 = CPU count)",
						Value:   constants.DefaultMaxWorkers,
					},
					&cli.IntFlag{
						Name:  "workflow-timeout",
						Usage: "Timeout for processing single workflow (seconds)",
						Value: constants.DefaultWorkflowTimeout,
					},
					&cli.IntFlag{
						Name:  "total-timeout",
						Usage: "Total timeout for analysis (seconds)",
						Value: constants.DefaultTotalTimeout,
					},
					&cli.BoolFlag{
						Name:  "no-progress",
						Usage: "Disable progress reporting",
					},
					&cli.BoolFlag{
						Name:  "no-ignores",
						Usage: "Disable inline ignore comments (flowlyt: ignore[...])",
					},
					&cli.StringFlag{
						Name:  "baseline",
						Usage: "Baseline file of accepted finding fingerprints to suppress",
					},
					&cli.StringFlag{
						Name:  "save-baseline",
						Usage: "Write the fingerprints of current findings to this file and exit successfully",
					},
					&cli.BoolFlag{
						Name:  "no-default-rules",
						Usage: "Disable default security rules",
					},
					&cli.BoolFlag{
						Name:  "no-dependabot",
						Usage: "Skip auditing .github/dependabot.yml",
					},
					&cli.BoolFlag{
						Name:  "enable-vuln-intel",
						Usage: "Enable vulnerability intelligence from OSV.dev (experimental)",
					},
					&cli.BoolFlag{
						Name:  "enable-policy-enforcement",
						Usage: "Legacy option: does not enforce policies",
					},
					&cli.StringFlag{
						Name:  "policy-config",
						Usage: "Legacy option: no policy file is loaded",
					},
					&cli.StringFlag{
						Name:  "compliance-frameworks",
						Usage: "Legacy option: no compliance frameworks are evaluated",
					},
					&cli.BoolFlag{
						Name:  "policy-report",
						Usage: "Legacy option: no policy report is generated",
					},
					&cli.StringFlag{
						Name:  "ai",
						Usage: "AI provider for finding verification (openai, gemini, claude, grok, perplexity)",
					},
					&cli.StringFlag{
						Name:    "ai-key",
						Usage:   "API key for AI provider (or use AI_API_KEY environment variable)",
						EnvVars: []string{"AI_API_KEY"},
					},
					&cli.StringFlag{
						Name:  "ai-model",
						Usage: "Specific AI model to use (optional, uses provider default)",
					},
					&cli.StringFlag{
						Name:  "ai-base-url",
						Usage: "Custom base URL for AI provider (for self-hosted models)",
					},
					&cli.IntFlag{
						Name:  "ai-timeout",
						Usage: "Timeout for a single AI request in seconds",
						Value: 30,
					},
					&cli.IntFlag{
						Name:  "ai-workers",
						Usage: "Number of AI batch requests dispatched concurrently",
						Value: ai.DefaultWorkers,
					},
					&cli.Float64Flag{
						Name:  "ai-fp-confidence",
						Usage: "Confidence at or above which an AI false-positive verdict is acted on (0 disables)",
						Value: 0.8,
					},
					&cli.BoolFlag{
						Name:  "ai-suppress-fp",
						Usage: "Drop findings the AI marks as false positives above --ai-fp-confidence (default: demote to INFO instead)",
					},
					&cli.BoolFlag{
						Name:  "ai-apply-severity",
						Usage: "Apply the AI's suggested severity to findings it verifies",
					},
				},
				Action: func(c *cli.Context) error { return scanAction(c, directory) },
			},
			{
				Name:    "analyze-org",
				Aliases: []string{"org"},
				Usage:   "Analyze all repositories in a GitHub organization",
				Flags: []cli.Flag{
					&cli.StringFlag{
						Name:     "organization",
						Aliases:  []string{"o"},
						Usage:    "GitHub organization name to analyze",
						Required: true,
					},
					&cli.StringFlag{
						Name:    "token",
						Aliases: []string{"t"},
						Usage:   "GitHub personal access token (optional - will auto-detect from gh CLI or GITHUB_TOKEN)",
						EnvVars: []string{"GITHUB_TOKEN"},
					},
					&cli.StringFlag{
						Name:    "output-format",
						Aliases: []string{"f"},
						Value:   constants.DefaultOutputFormat,
						Usage:   "Output format: cli, json, jsonl, markdown, sarif",
					},
					&cli.StringFlag{
						Name:    "output-file",
						Aliases: []string{"out"},
						Usage:   "Output file path (default: stdout)",
					},
					&cli.StringFlag{
						Name:    "config",
						Aliases: []string{"cfg"},
						Usage:   "Configuration file path",
					},
					&cli.StringFlag{
						Name:  "min-severity",
						Value: constants.DefaultMinSeverity,
						Usage: "Minimum severity level to report: INFO, LOW, MEDIUM, HIGH, CRITICAL",
					},
					&cli.IntFlag{
						Name:  "max-repos",
						Value: 100,
						Usage: "Maximum number of repositories to analyze (0 = no limit)",
					},
					&cli.StringFlag{
						Name:  "repo-filter",
						Usage: "Regular expression to filter repository names",
					},
					&cli.BoolFlag{
						Name:  "include-forks",
						Usage: "Include forked repositories in the analysis",
					},
					&cli.BoolFlag{
						Name:  "include-archived",
						Usage: "Include archived repositories in the analysis",
					},
					&cli.BoolFlag{
						Name:  "include-private",
						Value: true,
						Usage: "Include private repositories in the analysis",
					},
					&cli.BoolFlag{
						Name:  "include-public",
						Value: true,
						Usage: "Include public repositories in the analysis",
					},
					&cli.IntFlag{
						Name:  "max-workers",
						Value: constants.DefaultMaxWorkers,
						Usage: "Maximum number of concurrent workers (0 = CPU count)",
					},
					&cli.BoolFlag{
						Name:  "no-progress",
						Usage: "Disable progress reporting",
					},
					&cli.BoolFlag{
						Name:  "summary-only",
						Usage: "Show only organization-level summary, skip individual repository details",
					},
					&cli.StringFlag{
						Name:  "ai",
						Usage: "AI provider for finding verification (openai, gemini, claude, grok, perplexity)",
					},
					&cli.StringFlag{
						Name:    "ai-key",
						Usage:   "API key for AI provider (or use AI_API_KEY environment variable)",
						EnvVars: []string{"AI_API_KEY"},
					},
					&cli.StringFlag{
						Name:  "ai-model",
						Usage: "Specific AI model to use (optional, uses provider default)",
					},
					&cli.StringFlag{
						Name:  "ai-base-url",
						Usage: "Custom base URL for AI provider (for self-hosted models)",
					},
					&cli.IntFlag{
						Name:  "ai-timeout",
						Usage: "Timeout for AI analysis in seconds",
						Value: 30,
					},
				},
				Action: analyzeOrgAction,
			},
			{
				Name:   "mcp",
				Usage:  "Run as a Model Context Protocol (MCP) server over stdio",
				Action: mcpAction,
			},
			{
				Name:  "setup",
				Usage: "Install the Flowlyt agent skill and MCP configuration, optionally upgrading",
				Flags: []cli.Flag{
					&cli.BoolFlag{
						Name:  "skill",
						Usage: "Install the Flowlyt agent skill only",
					},
					&cli.BoolFlag{
						Name:  "mcp",
						Usage: "Configure the Flowlyt MCP server only",
					},
					&cli.BoolFlag{
						Name:  "upgrade",
						Usage: "Also upgrade Flowlyt to the latest release",
					},
					&cli.BoolFlag{
						Name:  "dry-run",
						Usage: "Show planned changes without writing files",
					},
					&cli.BoolFlag{
						Name:    "yes",
						Aliases: []string{"y"},
						Usage:   "Skip confirmation prompts",
					},
					&cli.StringSliceFlag{
						Name:  "client",
						Usage: "Client to configure: codex, opencode, claude-code, claude-desktop (repeatable or comma-separated)",
					},
				},
				Action: setupAction,
			},
			{
				Name:  "upgrade",
				Usage: "Upgrade Flowlyt to the latest GitHub release",
				Flags: []cli.Flag{
					&cli.BoolFlag{
						Name:  "check",
						Usage: "Only check for a newer release",
					},
					&cli.BoolFlag{
						Name:    "yes",
						Aliases: []string{"y"},
						Usage:   "Skip the confirmation prompt",
					},
				},
				Action: upgradeAction,
			},
			{
				Name:   "info",
				Usage:  "Show build, platform and installation information",
				Action: infoAction,
			},
			{
				Name:  "status",
				Usage: "Report agent skill and MCP setup state",
				Flags: []cli.Flag{
					&cli.BoolFlag{
						Name:  "json",
						Usage: "Emit a machine-readable report",
					},
				},
				Action: statusAction,
			},
			{
				Name:  "doctor",
				Usage: "Validate the Flowlyt installation and setup",
				Flags: []cli.Flag{
					&cli.BoolFlag{
						Name:  "offline",
						Usage: "Skip the GitHub release check",
					},
					&cli.BoolFlag{
						Name:  "json",
						Usage: "Emit diagnostics as JSON",
					},
				},
				Action: doctorAction,
			},
		},
	}

	installUsageErrorHandler(app)
	return app.RunContext(ctx, args)
}

func scanAction(c *cli.Context, directory string) error {
	if c.NArg() > 1 || (directory != "" && c.NArg() != 0) {
		return fmt.Errorf("expected one directory; see 'flowlyt scan --help'")
	}
	if c.NArg() == 1 {
		directory = c.Args().First()
		if directory == "" {
			return errors.ErrNoInputSpecified()
		}
	}
	if c.IsSet("repo") || c.IsSet("url") || c.IsSet("workflow") {
		if directory != "" {
			return fmt.Errorf("a directory cannot be combined with --repo, --url or --workflow")
		}
	} else {
		if directory == "" {
			directory = "."
		}
		if err := c.Set("repo", directory); err != nil {
			return err
		}
	}
	return scan(c, c.String("output"), c.String("output-file"))
}

// analyzeOrgAction handles the analyze-org command
func analyzeOrgAction(c *cli.Context) error {
	return analyzeOrganization(c, c.String("output-format"), c.String("output-file"))
}

// mcpAction runs the Model Context Protocol server on stdin/stdout.
func mcpAction(c *cli.Context) error {
	// c.Context carries the signal context created in main, so an interrupt
	// stops the server even while the client keeps stdin open.
	return mcp.NewServer(os.Stdin, os.Stdout, version).ServeContext(c.Context)
}

// setupAction installs the agent skill and MCP configuration.
func setupAction(c *cli.Context) error {
	return setup.Run(c.Context, setup.Options{
		Version: version,
		Commit:  currentCommit(),
		Skill:   c.Bool("skill"),
		MCP:     c.Bool("mcp"),
		Upgrade: c.Bool("upgrade"),
		DryRun:  c.Bool("dry-run"),
		Yes:     c.Bool("yes"),
		Clients: c.StringSlice("client"),
		Out:     c.App.Writer,
		Err:     c.App.ErrWriter,
		In:      c.App.Reader,
	})
}

// upgradeAction checks for and installs the latest release.
func upgradeAction(c *cli.Context) error {
	return setup.Upgrade(c.Context, setup.UpgradeOptions{
		Check:   c.Bool("check"),
		Yes:     c.Bool("yes"),
		Version: version,
		Commit:  currentCommit(),
		Out:     c.App.Writer,
		Err:     c.App.ErrWriter,
		In:      c.App.Reader,
	})
}

// infoAction prints build and installation information.
func infoAction(c *cli.Context) error {
	return setup.Info(setup.DiagnosticsOptions{
		Version:   version,
		Commit:    currentCommit(),
		BuildDate: currentBuildDate(),
		Context:   c.Context,
		Out:       c.App.Writer,
		Err:       c.App.ErrWriter,
	})
}

// statusAction reports setup state, exiting 1 when something is missing.
func statusAction(c *cli.Context) error {
	healthy, err := setup.Status(setup.DiagnosticsOptions{
		Version: version,
		Commit:  currentCommit(),
		Context: c.Context,
		JSON:    c.Bool("json"),
		Out:     c.App.Writer,
		Err:     c.App.ErrWriter,
	})
	if err != nil {
		return err
	}
	if !healthy {
		return &exitCodeError{code: 1}
	}
	return nil
}

// doctorAction validates the installation, exiting 1 when a check failed.
func doctorAction(c *cli.Context) error {
	healthy, err := setup.Doctor(setup.DiagnosticsOptions{
		Version: version,
		Commit:  currentCommit(),
		Context: c.Context,
		JSON:    c.Bool("json"),
		Offline: c.Bool("offline"),
		Out:     c.App.Writer,
		Err:     c.App.ErrWriter,
	})
	if err != nil {
		return err
	}
	if !healthy {
		return &exitCodeError{code: 1}
	}
	return nil
}

// currentBuildDate reports the linker value or the embedded VCS time.
func currentBuildDate() string {
	if buildDate != "" {
		return buildDate
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, setting := range info.Settings {
		if setting.Key == "vcs.time" && setting.Value != "" {
			return setting.Value
		}
	}
	return ""
}

// currentCommit reports the embedded VCS revision unless the linker set one.
func currentCommit() string {
	if commit != "" && commit != "unknown" {
		return commit
	}
	return buildCommit()
}

// buildCommit extracts the short revision the Go toolchain embeds in builds
// made from a VCS checkout.
func buildCommit() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	for _, setting := range info.Settings {
		if setting.Key == "vcs.revision" && setting.Value != "" {
			if len(setting.Value) > 7 {
				return setting.Value[:7]
			}
			return setting.Value
		}
	}
	return "unknown"
}

// loadAndOverrideConfig loads configuration and applies CLI flag overrides
func loadAndOverrideConfig(c *cli.Context, outputFormat, outputFile string) (*config.Config, error) {
	// Load configuration from the explicit --config path when given, otherwise
	// auto-discover .flowlyt.yml from the working directory and then $HOME.
	cfg, err := config.LoadConfig(c.String("config"))
	if err != nil {
		return nil, errors.NewConfigError("Failed to load configuration", err,
			"Check the .flowlyt.yml file syntax if it exists",
			"Configuration file is optional - remove it if there are syntax errors",
		)
	}

	// Override config with CLI flags (normalize severity to uppercase)
	if c.String("min-severity") != constants.DefaultMinSeverity {
		cfg.Output.MinSeverity = strings.ToUpper(c.String("min-severity"))
	}
	if c.String("output") != constants.DefaultOutputFormat {
		cfg.Output.Format = c.String("output")
	}
	if c.String("output-file") != "" {
		cfg.Output.File = c.String("output-file")
	}

	// Handle rule enable/disable flags
	if enabledRules := c.StringSlice("enable-rules"); len(enabledRules) > 0 {
		cfg.Rules.Enabled = append(cfg.Rules.Enabled, enabledRules...)
	}
	if disabledRules := c.StringSlice("disable-rules"); len(disabledRules) > 0 {
		cfg.Rules.Disabled = append(cfg.Rules.Disabled, disabledRules...)
	}

	return cfg, nil
}

// acquireRepository handles repository acquisition (API fetch or local path)
func acquireRepository(c *cli.Context, repoURL, repoPath, platform string) (string, func(), error) {
	var repoLocalPath string
	var cleanup func()

	if repoURL != "" {
		// Auto-detect platform from URL if not explicitly specified
		if platform == constants.PlatformGitHub && c.String("platform") == constants.PlatformGitHub {
			// Check if URL is actually GitLab
			if gitlab.IsGitLabURL(repoURL) {
				platform = constants.PlatformGitLab
				statusf("Auto-detected GitLab repository, switching to GitLab platform\n")
			}
		}

		statusf("⚡ Fetching workflow files from %s...\n", repoURL)

		var workflowContents map[string][]byte
		var err error

		switch platform {
		case constants.PlatformGitHub:
			owner, repo, parseErr := github.ParseRepositoryURL(repoURL)
			if parseErr != nil {
				return "", nil, parseErr
			}

			// Prefer explicit token flag, falling back to env/gh auth
			var ghClient *github.Client
			if token := c.String("github-token"); token != "" {
				ghClient = github.NewClientWithToken(token)
			} else {
				ghClient = github.NewClient()
			}
			ref := c.String("ref")
			if ref != "" {
				statusf("Downloading workflow files from GitHub repository: %s/%s (ref: %s)\n", owner, repo, ref)
			} else {
				statusf("Downloading workflow files from GitHub repository: %s/%s\n", owner, repo)
			}
			workflowContents, err = ghClient.GetWorkflowFilesContents(owner, repo, ref)
			if err != nil {
				if github.IsRateLimitError(err) {
					return "", nil, fmt.Errorf("GitHub API rate limit exceeded\n\nTip: Authenticate to get a higher rate limit:\n  flowlyt scan --github-token $(gh auth token) ...\n  or set: export GITHUB_TOKEN=$(gh auth token)")
				}
				return "", nil, fmt.Errorf("failed to fetch workflow files from %s: %w", repoURL, err)
			}

			if len(workflowContents) == 0 {
				return "", nil, fmt.Errorf("no workflow files found in repository %s/%s", owner, repo)
			}

			statusf("✅ Successfully fetched %d workflow files\n", len(workflowContents))

			// Dependabot configuration lives outside .github/workflows, so it
			// must be fetched separately. Its absence is normal and must not
			// fail the scan.
			if !c.Bool("no-dependabot") {
				for _, candidate := range []string{".github/dependabot.yml", ".github/dependabot.yaml"} {
					content, found, err := ghClient.GetFileContent(owner, repo, candidate, ref)
					if err != nil {
						if c.Bool("verbose") {
							statusf("⚠️  Could not fetch %s: %v\n", candidate, err)
						}
						break
					}
					if found {
						workflowContents[candidate] = content
						break
					}
				}
			}

			// Create a temporary directory to store the fetched workflows
			tempDir, err := os.MkdirTemp("", "flowlyt-workflows-*")
			if err != nil {
				return "", nil, fmt.Errorf("failed to create temporary directory: %w", err)
			}

			// Write workflow files to temporary directory
			for path, content := range workflowContents {
				fullPath := filepath.Join(tempDir, path)
				if err := os.MkdirAll(filepath.Dir(fullPath), 0750); err != nil {
					os.RemoveAll(tempDir)
					return "", nil, fmt.Errorf("failed to create workflow directory structure: %w", err)
				}
				if err := os.WriteFile(fullPath, content, 0644); err != nil {
					os.RemoveAll(tempDir)
					return "", nil, fmt.Errorf("failed to write workflow file: %w", err)
				}
			}

			repoLocalPath = tempDir
			cleanup = func() {
				statusf("Cleaning up temporary directory %s...\n", repoLocalPath)
				os.RemoveAll(repoLocalPath)
			}

		case constants.PlatformGitLab:
			// For GitLab, we still need to use cloning for now as GitLab API implementation would be similar
			// but requires separate implementation. This could be added in a future enhancement.
			ref := c.String("ref")
			if ref != "" {
				statusf("Cloning GitLab repository: %s (ref: %s)...\n", repoURL, ref)
			} else {
				statusf("Cloning GitLab repository: %s...\n", repoURL)
			}
			gitlabInstance := c.String("gitlab-instance")
			client, err := gitlab.NewClient(gitlabInstance)
			if err != nil {
				return "", nil, fmt.Errorf("failed to create GitLab client: %w", err)
			}

			tempDir := c.String("temp-dir")
			repoLocalPath, err := client.CloneRepositoryWithBranch(repoURL, tempDir, ref)
			if err != nil {
				return "", nil, fmt.Errorf("failed to clone GitLab repository: %w", err)
			}

			// Set up cleanup function if we created a temporary directory
			tempDirFlag := c.String("temp-dir")
			if tempDirFlag == "" {
				cleanup = func() {
					statusf("Cleaning up temporary directory %s...\n", repoLocalPath)
					os.RemoveAll(repoLocalPath)
				}
			}

			return repoLocalPath, cleanup, nil

		default:
			return "", nil, fmt.Errorf("repository fetching from URL is not supported for platform: %s", platform)
		}
	} else if repoPath != "" {
		repoLocalPath = repoPath
	}

	return repoLocalPath, cleanup, nil
}

// extractRepositoryOwnerFromURL extracts the repository owner/organization from a repository URL
func extractRepositoryOwnerFromURL(repoURL, platform string) string {
	switch platform {
	case constants.PlatformGitHub:
		owner, _, err := github.ParseRepositoryURL(repoURL)
		if err == nil {
			return owner
		}
	case constants.PlatformGitLab:
		_, owner, _, err := gitlab.ParseRepositoryURL(repoURL)
		if err == nil {
			return owner
		}
	}
	return ""
}

// findWorkflowFiles finds workflow files based on platform and input
func findWorkflowFiles(workflowFile, repoLocalPath, platform string) ([]parser.WorkflowFile, error) {
	var workflowFiles []parser.WorkflowFile
	var err error

	if workflowFile == "-" {
		// stdin is a stream, not a path: keep the display name stable so
		// findings point at something meaningful.
		fmt.Fprintln(os.Stderr, "Reading workflow from stdin...")
		if platform == constants.PlatformGitLab {
			workflowFiles, err = gitlab.LoadGitLabWorkflowFromReader(os.Stdin, "stdin.yml")
		} else {
			workflowFiles, err = parser.LoadWorkflowFromReader(os.Stdin, "stdin.yml")
		}
		if err != nil {
			return nil, fmt.Errorf("failed to load workflow from stdin: %w", err)
		}
	} else if workflowFile != "" {
		statusf("Scanning single workflow file %s...\n", workflowFile)
		if platform == constants.PlatformGitLab {
			workflowFiles, err = gitlab.LoadSingleGitLabWorkflow(workflowFile)
		} else {
			workflowFiles, err = parser.LoadSingleWorkflow(workflowFile)
		}
		if err != nil {
			return nil, fmt.Errorf("failed to load workflow file: %w", err)
		}
	} else {
		switch platform {
		case constants.PlatformGitHub:
			statusf("Scanning GitHub Actions workflows in %s\n", repoLocalPath)
			workflowFiles, err = parser.FindWorkflows(repoLocalPath)
		case constants.PlatformGitLab:
			statusf("Scanning GitLab CI/CD pipelines in %s\n", repoLocalPath)
			workflowFiles, err = gitlab.FindGitLabWorkflows(repoLocalPath)
		default:
			return nil, errors.ErrUnsupportedPlatform(platform, constants.SupportedPlatforms)
		}

		if err != nil {
			return nil, fmt.Errorf("failed to find workflow files: %w", err)
		}
	}

	return workflowFiles, nil
}

// prepareSecurityRules prepares and filters security rules based on configuration and platform
func prepareSecurityRules(c *cli.Context, cfg *config.Config, platform string) ([]rules.Rule, error) {
	var allRules []rules.Rule

	if c.Bool("no-default-rules") {
		allRules = []rules.Rule{}
	} else {
		// Always start with standard rules
		allRules = rules.StandardRules()

		// Add GitLab-specific rules if targeting GitLab
		if platform == constants.PlatformGitLab {
			allRules = append(allRules, gitlab.GitLabRules()...)
		}

		// FORBIDDEN_USES is opt-in: it is only constructed when the user has
		// configured an allowlist or denylist, so it is never a no-op rule.
		if forbiddenUses := rules.NewForbiddenUsesRule(
			cfg.Rules.ForbiddenUses.Allow,
			cfg.Rules.ForbiddenUses.Deny,
		); forbiddenUses != nil {
			allRules = append(allRules, *forbiddenUses)
		}
	}

	// Convert platform string to Platform enum and filter rules
	targetPlatform := rules.StringToPlatform(platform)
	platformCompatibleRules := rules.FilterRulesByPlatform(allRules, targetPlatform)

	// Filter rules based on configuration (enabled/disabled rules)
	filteredRules := []rules.Rule{}
	for _, rule := range platformCompatibleRules {
		if cfg.IsRuleEnabled(rule.ID) {
			filteredRules = append(filteredRules, rule)
		}
	}

	return filteredRules, nil
}

// Overlap the repository walk with workflow analysis. The caller must join
// discovery before removing a temporary checkout, including on early errors.
func discoverScanInputs(workflowFile, repoLocalPath, platform string) ([]parser.WorkflowFile, func() []agentconfig.File, error) {
	var discovery sync.WaitGroup
	var files []agentconfig.File
	var discoveryErr error
	if workflowFile == "" && repoLocalPath != "" {
		discovery.Go(func() { files, discoveryErr = agentconfig.Discover(repoLocalPath) })
	}
	agents := sync.OnceValue(func() []agentconfig.File {
		discovery.Wait()
		if discoveryErr != nil {
			fmt.Fprintf(os.Stderr, "⚠️  Skipping AI agent configuration analysis: %v\n", discoveryErr)
		}
		return files
	})

	workflows, err := findWorkflowFiles(workflowFile, repoLocalPath, platform)
	if err != nil {
		if len(agents()) == 0 || (platform == constants.PlatformGitHub && !stderrors.Is(err, parser.ErrNoWorkflows)) {
			return nil, nil, err
		}
		// An agent-only repository is still a valid scan target.
		fmt.Fprintf(os.Stderr, "⚠️  %v\n", err)
	}
	return workflows, agents, nil
}

func interactiveScan(c *cli.Context, cfg *config.Config) bool {
	return cfg.Output.Format == constants.OutputFormatCLI && cfg.Output.File == "" &&
		c.String("save-baseline") == "" && terminal.IsTerminalWriter(c.App.Writer)
}

// runAnalysis executes all analysis steps on the workflow files using concurrent processing
func runAnalysis(c *cli.Context, workflowFiles []parser.WorkflowFile, standardRules []rules.Rule, policyEngine *policies.PolicyEngine, cfg *config.Config, repoURL string) ([]rules.Finding, error) {
	processorConfig := &concurrent.ProcessorConfig{
		MaxWorkers:      c.Int("max-workers"),
		WorkflowTimeout: time.Duration(c.Int("workflow-timeout")) * time.Second,
		TotalTimeout:    time.Duration(c.Int("total-timeout")) * time.Second,
		ShowProgress:    !c.Bool("no-progress") && interactiveScan(c, cfg),
		BufferSize:      100,
	}

	// Create processor
	processor := concurrent.NewConcurrentProcessor(processorConfig)

	// Inherit the process context so an interrupt cancels the scan and lets
	// deferred cleanup run.
	ctx := c.Context
	if ctx == nil {
		ctx = context.Background()
	}

	// Process workflows concurrently
	findings, err := processor.ProcessWorkflows(ctx, workflowFiles, standardRules, policyEngine, cfg)
	if err != nil {
		return nil, err
	}

	// Enhance findings with GitHub URLs if scanning a remote GitHub repository
	if repoURL != "" && github.IsGitHubRepository(repoURL) {
		branch := c.String("ref")
		if strings.TrimSpace(branch) == "" {
			// Auto-detect default branch
			owner, repo, parseErr := github.ParseRepositoryURL(repoURL)
			if parseErr == nil {
				ghClient := github.NewClient()
				if detectedBranch, err := ghClient.GetDefaultBranch(owner, repo); err == nil && detectedBranch != "" {
					branch = detectedBranch
					if c.Bool("verbose") {
						statusf("🔍 Auto-detected default branch: %s\n", branch)
					}
				} else {
					// Fallback to main if detection fails
					branch = "main"
				}
			} else {
				branch = "main"
			}
		}
		for i := range findings {
			findings[i].GitHubURL = github.GenerateFileURLWithBranch(repoURL, findings[i].FilePath, findings[i].LineNumber, branch)
		}
	}

	// Enhance findings with GitLab URLs if scanning a remote GitLab repository
	if repoURL != "" && gitlab.IsGitLabURL(repoURL) {
		branch := c.String("ref")
		if strings.TrimSpace(branch) == "" {
			// Try to detect GitLab default branch
			instanceURL, owner, repo, parseErr := gitlab.ParseRepositoryURL(repoURL)
			if parseErr == nil {
				if detectedBranch := gitlab.FetchGitLabDefaultBranch(instanceURL, owner, repo); detectedBranch != "" {
					branch = detectedBranch
					if c.Bool("verbose") {
						statusf("🔍 Auto-detected default branch: %s\n", branch)
					}
				} else {
					// GitLab typically uses 'main' or 'master'
					branch = "main"
				}
			} else {
				branch = "main"
			}
		}
		for i := range findings {
			findings[i].GitLabURL = gitlab.GenerateFileURLWithBranch(repoURL, findings[i].FilePath, findings[i].LineNumber, branch)
		}
	}

	return findings, nil
}

// runAgentConfigAnalysis audits AI agent and MCP configuration files through
// the same rule engine as workflows. Only AI_AGENT rules run: a JSON manifest
// is not a CI workflow, so workflow rules would only misfire on it.
func runAgentConfigAnalysis(files []agentconfig.File, standardRules []rules.Rule, cfg *config.Config) ([]rules.Finding, error) {
	agentRules := rules.FilterRulesByCategory(standardRules, rules.AIAgent)
	if len(agentRules) == 0 {
		return nil, nil
	}

	engine := rules.NewRuleEngine(cfg)
	// Agent configuration has no jobs, triggers or permissions for the
	// context analyzer to reason about.
	engine.SetContextAware(false)

	var findings []rules.Finding
	for _, file := range files {
		workflow := parser.WorkflowFile{Path: file.Path, Name: file.Name, Content: file.Content}
		ruleFindings, err := engine.ExecuteRules(workflow, agentRules)
		if err != nil {
			return nil, fmt.Errorf("failed to scan agent configuration %s: %w", file.Path, err)
		}
		findings = append(findings, ruleFindings...)
	}
	return findings, nil
}

// runDependabotAnalysis discovers and audits Dependabot configuration files.
//
// Dependabot config is a separate input type from CI workflows: it has its own
// schema and its own rule set, so it does not pass through the workflow
// concurrent processor. A repository is expected to have at most one such file,
// so the checks run sequentially.
//
// A repository with no Dependabot configuration is a normal state and yields no
// findings rather than an error.
func runDependabotAnalysis(c *cli.Context, repoLocalPath string, cfg *config.Config, repoURL string) ([]rules.Finding, error) {
	configFiles, err := dependabot.FindConfigs(repoLocalPath)
	if err != nil {
		return nil, err
	}

	if len(configFiles) == 0 {
		return nil, nil
	}

	if c.Bool("verbose") {
		statusf("Found %d Dependabot configuration file(s).\n", len(configFiles))
	}

	findings := dependabot.CheckAll(configFiles, cfg)

	// Mirror the workflow pipeline's URL enrichment so Dependabot findings link
	// back to the correct line on the remote host.
	if repoURL != "" && github.IsGitHubRepository(repoURL) {
		branch := resolveRepositoryBranch(c, repoURL)
		for i := range findings {
			findings[i].GitHubURL = github.GenerateFileURLWithBranch(
				repoURL, findings[i].FilePath, findings[i].LineNumber, branch,
			)
		}
	}

	return findings, nil
}

// resolveRepositoryBranch determines which branch to link findings against,
// preferring an explicit --ref and falling back to the repository's default
// branch.
func resolveRepositoryBranch(c *cli.Context, repoURL string) string {
	if branch := strings.TrimSpace(c.String("ref")); branch != "" {
		return branch
	}

	owner, repo, err := github.ParseRepositoryURL(repoURL)
	if err == nil {
		ghClient := github.NewClient()
		if detected, err := ghClient.GetDefaultBranch(owner, repo); err == nil && detected != "" {
			return detected
		}
	}

	return "main"
}

// enhanceFindingsWithAI performs AI analysis on findings if AI is enabled.
//
// workflowFiles supplies the surrounding workflow source so that each finding
// can be sent with its triggers, permissions, full step definition, and a
// source snippet. Without that context a model is asked to judge, for example,
// whether a step runs in a privileged job while being told nothing about the
// job's permissions.
func enhanceFindingsWithAI(c *cli.Context, findings []rules.Finding, workflowFiles []parser.WorkflowFile) ([]rules.Finding, error) {
	aiProvider := c.String("ai")
	if aiProvider == "" {
		return findings, nil // No AI analysis requested
	}

	apiKey := c.String("ai-key")
	if apiKey == "" {
		return nil, fmt.Errorf("AI provider specified but no API key provided. Use --ai-key flag or set AI_API_KEY environment variable")
	}

	// Validate AI provider
	if err := ai.ValidateProvider(aiProvider); err != nil {
		return nil, err
	}

	statusf("🤖 Initializing AI analysis with %s...\n", aiProvider)

	// Create AI configuration
	aiConfig := ai.Config{
		Provider:    ai.Provider(aiProvider),
		APIKey:      apiKey,
		Model:       c.String("ai-model"),
		BaseURL:     c.String("ai-base-url"),
		Timeout:     c.Int("ai-timeout"),
		MaxTokens:   1000,
		Temperature: 0.3,
	}

	// Create AI client
	client, err := ai.NewClient(aiConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create AI client: %w", err)
	}
	defer client.Close()

	// Create AI analyzer
	analyzer := ai.NewAnalyzerWithOptions(client, ai.Options{
		RequestTimeout: time.Duration(c.Int("ai-timeout")) * time.Second,
		Workers:        c.Int("ai-workers"),
		Contexts:       ai.NewContextProvider(workflowFiles),
		NoProgress:     c.Bool("no-progress"),
	})
	defer analyzer.Close()

	statusf("🔍 Analyzing %d findings with AI...\n", len(findings))

	// Analyze findings
	ctx := context.Background()
	enhancedFindings, err := analyzer.AnalyzeFindings(ctx, findings)
	if err != nil {
		// Log the timeout/cancellation as a warning but use whatever partial results were returned.
		// Individual findings already carry AIError where the batch failed.
		fmt.Fprintf(os.Stderr, "Warning: AI analysis incomplete: %v\n", err)
		// fall through and return partial results
	}

	// Convert enhanced findings back to regular findings with AI fields
	// populated, and act on the verdict.
	//
	// Previously the verdict was recorded but never used: a finding the model
	// judged a false positive at 95% confidence was still reported unchanged,
	// so the analysis cost tokens and latency without changing the output.
	fpThreshold := c.Float64("ai-fp-confidence")
	suppressFP := c.Bool("ai-suppress-fp")
	applySeverity := c.Bool("ai-apply-severity")

	var suppressed, demoted, resevered int

	var resultFindings []rules.Finding
	for _, enhanced := range enhancedFindings {
		finding := enhanced.Finding

		if enhanced.AISkipped {
			finding.AISkipped = true
			finding.AISkipReason = enhanced.AISkipReason
			// AIVerified stays false — AI was not run
			resultFindings = append(resultFindings, finding)
			continue
		}

		if enhanced.AIError != "" {
			finding.AIError = enhanced.AIError
			finding.AIVerified = true // AI ran but errored
		} else if enhanced.AIVerification != nil {
			finding.AIVerified = true // AI ran and returned a result
			finding.AILikelyFalsePositive = &enhanced.AIVerification.IsLikelyFalsePositive
			finding.AIConfidence = enhanced.AIVerification.Confidence
			finding.AIReasoning = enhanced.AIVerification.Reasoning
			finding.AISuggestedSeverity = enhanced.AIVerification.Severity
			if enhanced.AIVerification.Remediation != "" {
				finding.AIRemediation = enhanced.AIVerification.Remediation
			}

			v := enhanced.AIVerification

			// A confident false-positive verdict either removes the finding or
			// demotes it out of the way. Demotion is the default because a
			// model's judgement should not silently delete a security finding;
			// suppression is opt-in for users who trust it.
			actOnFP := fpThreshold > 0 && v.IsLikelyFalsePositive && v.Confidence >= fpThreshold
			if actOnFP {
				if suppressFP {
					suppressed++
					continue
				}
				if finding.Severity != rules.Info {
					finding.Severity = rules.Info
					demoted++
				}
			} else if applySeverity {
				if s, ok := parseSeverity(v.Severity); ok && s != finding.Severity {
					finding.Severity = s
					resevered++
				}
			}
		}

		resultFindings = append(resultFindings, finding)
	}

	if suppressed > 0 || demoted > 0 || resevered > 0 {
		statusf("🤖 AI verdicts applied: %d suppressed, %d demoted to INFO, %d re-severitied\n",
			suppressed, demoted, resevered)
	}

	// Print AI analysis summary
	summary := ai.GetSummary(enhancedFindings)
	modelName := aiConfig.Model
	if modelName == "" {
		modelName = ai.GetDefaultModel(aiConfig.Provider)
	}
	ai.PrintAISummary(terminal.New(os.Stderr, os.Stderr), summary, client.GetProvider(), modelName)

	return resultFindings, nil
}

// scanFilters carries the finding-level filters applied before reporting.
type scanFilters struct {
	NoIgnores        bool
	BaselinePath     string
	SaveBaselinePath string
	Sources          suppress.Sources
}

// processAndGenerateReport filters findings, generates reports, and prints summary
func processAndGenerateReport(allFindings []rules.Finding, cfg *config.Config, outputFormat, outputFile string, startTime time.Time, workflowsCount, rulesCount int, repoLocalPath string, repoURL string, enableVulnIntel bool, verbose bool, astStats *astutil.Stats, failOn string, filters scanFilters) error {
	// Inline ignore comments are honored before any other filter so the
	// suppressed count reflects what was actually removed from the scan.
	allFindings, inlineSuppressed := applyInlineIgnores(allFindings, filters)

	// Filter findings based on configuration
	filteredFindings := []rules.Finding{}
	for _, finding := range allFindings {
		// Check if finding should be ignored based on configuration
		if cfg.ShouldIgnoreForRule(finding.RuleID, finding.Evidence, finding.FilePath) {
			continue
		}

		// Check minimum severity
		if !shouldIncludeSeverity(string(finding.Severity), cfg.Output.MinSeverity) {
			continue
		}

		filteredFindings = append(filteredFindings, finding)
	}

	// Sort findings by severity
	sortedFindings := report.SortFindingsBySeverity(filteredFindings)

	// Deduplicate up front so the summary count matches the findings emitted by
	// every report format (JSON/SARIF dedup internally; previously the summary
	// was computed on the pre-dedup list, so the headline count could exceed the
	// number of findings actually reported).
	sortedFindings = report.DeduplicateFindings(sortedFindings)

	// Saving a baseline writes the current fingerprints and exits successfully
	// without applying a baseline or failing on findings.
	if filters.SaveBaselinePath != "" {
		if err := baseline.SaveFindings(filters.SaveBaselinePath, sortedFindings); err != nil {
			return err
		}
		statusf("Baseline written to %s (%d finding(s))\n", filters.SaveBaselinePath, len(sortedFindings))
		return nil
	}

	baselined := 0
	if filters.BaselinePath != "" {
		b, err := baseline.Load(filters.BaselinePath)
		if err != nil {
			return err
		}
		sortedFindings, baselined = b.Filter(sortedFindings)
	}

	// Calculate summary
	summary := report.CalculateSummary(sortedFindings)
	summary.Suppressed = inlineSuppressed
	summary.Baselined = baselined

	// Create scan result
	suppressedCount := 0
	generatedCount := 0
	if astStats != nil {
		suppressedCount = astStats.SuppressedReachability
		generatedCount = astStats.GeneratedDataFlows
	}

	// Prefer remote URL for display when scanning a remote repository
	displayRepo := repoLocalPath
	if strings.TrimSpace(repoURL) != "" {
		displayRepo = repoURL
	}

	result := report.ScanResult{
		Repository:      displayRepo,
		ScanTime:        startTime,
		Duration:        time.Since(startTime),
		WorkflowsCount:  workflowsCount,
		RulesCount:      rulesCount,
		Findings:        sortedFindings,
		Summary:         summary,
		SuppressedCount: suppressedCount,
		GeneratedByAST:  generatedCount,
	}

	// Use configuration for output format and file
	actualOutputFormat := cfg.Output.Format
	actualOutputFile := cfg.Output.File

	// CLI overrides config
	if outputFormat != constants.DefaultOutputFormat {
		actualOutputFormat = outputFormat
	}
	if outputFile != "" {
		actualOutputFile = outputFile
	}

	// Generate report. Machine formats go to stdout unless --output-file was
	// explicitly given; they never write an implicit timestamped file.

	// Use intelligence-enhanced reporting if enabled
	if enableVulnIntel {
		intelGenerator := report.NewIntelligenceGenerator(result, actualOutputFormat, verbose, actualOutputFile, true)
		if err := intelGenerator.GenerateWithIntelligence(); err != nil {
			// Fall back to standard reporting on error
			statusf("Warning: Intelligence-enhanced reporting failed, falling back to standard report: %v\n", err)
			reportGenerator := report.NewGenerator(result, actualOutputFormat, verbose, actualOutputFile)
			if err := reportGenerator.Generate(); err != nil {
				return fmt.Errorf("failed to generate report: %w", err)
			}
		}
	} else {
		reportGenerator := report.NewGenerator(result, actualOutputFormat, verbose, actualOutputFile)
		if err := reportGenerator.Generate(); err != nil {
			return fmt.Errorf("failed to generate report: %w", err)
		}
	}

	// Print a concise completion line only for machine/file formats; the CLI
	// report already prints its own header, duration, and summary. JSONL is a
	// strict line-oriented stream, so it gets no extra text at all.
	if actualOutputFormat != constants.OutputFormatCLI && actualOutputFormat != constants.OutputFormatJSONL {
		statusf("\nScan completed in %s — %d issue(s) (%d critical, %d high, %d medium, %d low, %d info)\n",
			time.Since(startTime).Round(time.Millisecond),
			summary.Total, summary.Critical, summary.High, summary.Medium, summary.Low, summary.Info)
	}

	if failOn != "" {
		threshold := constants.SeverityLevels[strings.ToUpper(failOn)]
		for _, finding := range sortedFindings {
			level, known := constants.SeverityLevels[string(finding.Severity)]
			if !known || level < threshold {
				continue
			}
			fmt.Fprintf(os.Stderr, "Failing: %s (%s) in %s meets --fail-on %s\n",
				finding.RuleID, finding.Severity, finding.FilePath, strings.ToUpper(failOn))
			return &exitCodeError{code: 2}
		}
	}

	return nil
}

// applyInlineIgnores applies flowlyt ignore comments unless --no-ignores was
// given, returning the remaining findings and the number suppressed.
func applyInlineIgnores(findings []rules.Finding, filters scanFilters) ([]rules.Finding, int) {
	if filters.NoIgnores {
		return findings, 0
	}
	return suppress.Apply(findings, filters.Sources, suppress.Options{})
}

// validateInputs validates all user inputs before processing
func validateInputs(c *cli.Context, validator *validation.Validator, outputFormat, outputFile string) error {
	// Validate platform
	if err := validator.ValidatePlatform(c.String("platform")); err != nil {
		return err
	}

	// Validate repository path
	if err := validator.ValidateRepository(c.String("repo")); err != nil {
		return err
	}

	// Validate repository URL
	if err := validator.ValidateURL(c.String("url")); err != nil {
		return err
	}

	// Validate workflow file
	if err := validator.ValidateWorkflowFile(c.String("workflow")); err != nil {
		return err
	}

	// Validate output format
	if err := validator.ValidateOutputFormat(outputFormat); err != nil {
		return err
	}

	// Validate output file
	if err := validator.ValidateOutputFile(outputFile); err != nil {
		return err
	}

	// Validate severity level
	if err := validator.ValidateSeverity(c.String("min-severity")); err != nil {
		return err
	}

	if err := validator.ValidateSeverity(c.String("fail-on")); err != nil {
		return err
	}

	// Validate entropy threshold
	if err := validator.ValidateEntropyThreshold(c.Float64("entropy-threshold")); err != nil {
		return err
	}

	// Validate that at least one input source is specified
	repoPath := c.String("repo")
	repoURL := c.String("url")
	workflowFile := c.String("workflow")

	if repoPath == "" && repoURL == "" && workflowFile == "" {
		return errors.ErrNoInputSpecified()
	}

	// Validate that only one input source is specified
	inputCount := 0
	if repoPath != "" {
		inputCount++
	}
	if repoURL != "" {
		inputCount++
	}
	if workflowFile != "" {
		inputCount++
	}

	if inputCount > 1 {
		return errors.NewValidationError("Multiple input sources specified", "input", nil,
			"Specify only one of --repo, --url, or --workflow",
			"Use --repo for local repositories, --url for remote repositories, or --workflow for single files",
		)
	}

	return nil
}

func scan(c *cli.Context, outputFormat, outputFile string) error {
	startTime := time.Now()

	// Initialize validator and validate all inputs
	validator := validation.NewValidator()
	if err := validateInputs(c, validator, outputFormat, outputFile); err != nil {
		return err
	}

	// Load and override configuration
	cfg, err := loadAndOverrideConfig(c, outputFormat, outputFile)
	if err != nil {
		return err
	}

	// If explicit tokens are provided, ensure they are visible to helpers that read env
	if ghTok := c.String("github-token"); strings.TrimSpace(ghTok) != "" {
		os.Setenv("GITHUB_TOKEN", ghTok)
	}
	if glTok := c.String("gitlab-token"); strings.TrimSpace(glTok) != "" {
		os.Setenv("GITLAB_TOKEN", glTok)
	}

	// Get the repository path, URL, or workflow file
	repoPath := c.String("repo")
	repoURL := c.String("url")
	workflowFile := c.String("workflow")

	if interactiveScan(c, cfg) {
		setup.PrintBanner(terminal.New(c.App.Writer, c.App.ErrWriter), version, currentCommit())
	}

	// Get platform from CLI
	platform := c.String("platform")

	// Handle repository acquisition
	repoLocalPath, cleanup, err := acquireRepository(c, repoURL, repoPath, platform)
	if err != nil {
		return err
	}
	if cleanup != nil {
		defer cleanup()
	}

	workflowFiles, agents, err := discoverScanInputs(workflowFile, repoLocalPath, platform)
	if err != nil {
		return err
	}
	defer agents()

	// Line mappers are memoised per workflow content and shared across rules.
	// Releasing them when the scan ends keeps the cache's lifetime tied to the
	// scan rather than to the process, which matters for the long-running
	// organization command that scans many repositories in sequence.
	defer linenum.DefaultCache().Reset()

	statusf("Found %d workflow files.\n", len(workflowFiles))

	// Extract and set repository owner from URL if available
	if repoURL != "" {
		owner := extractRepositoryOwnerFromURL(repoURL, platform)
		if owner != "" {
			for i := range workflowFiles {
				workflowFiles[i].RepositoryOwner = owner
			}
			if c.Bool("verbose") {
				statusf("🔍 Repository owner detected: %s\n", owner)
			}
		}
	}

	// Analyze workflows
	var allFindings []rules.Finding

	// Get standard security rules based on platform
	standardRules, err := prepareSecurityRules(c, cfg, platform)
	if err != nil {
		return err
	}

	// Load custom policies if specified
	var policyEngine *policies.PolicyEngine
	if policyPath := c.String("policy"); policyPath != "" {
		policyFiles, err := policies.LoadPolicyFiles(policyPath)
		if err != nil {
			return fmt.Errorf("failed to load policy files: %w", err)
		}

		statusf("Loaded %d policy files.\n", len(policyFiles))
		policyEngine = policies.NewPolicyEngine(policyFiles)
	}

	// AST construction reads immutable workflow bytes and is independent of
	// the rule engine. Join it before consuming results, including on error.
	var astInsights map[string]*astutil.Insight
	var astWork sync.WaitGroup
	astWork.Go(func() { astInsights = astutil.CollectInsights(workflowFiles) })
	allFindings, err = runAnalysis(c, workflowFiles, standardRules, policyEngine, cfg, repoURL)
	astWork.Wait()
	if err != nil {
		return err
	}

	// Taint analysis is GitHub Actions specific: GitLab pipelines have a
	// different job model and no steps[].run to taint. Its findings use the
	// shared Finding model, so they merge here and pass through the same
	// suppression, baseline and reporting stages below. Findings already
	// covered by the pattern-based injection rule are dropped.
	if platform == constants.PlatformGitHub {
		taintFindings := taint.Dedupe(taint.AnalyzeAll(workflowFiles), allFindings)
		allFindings = append(allFindings, filterFindingsByRuleToggle(taintFindings, cfg)...)
	}

	// Audit Dependabot configuration. This is a separate input type with its
	// own schema, so it runs through its own pipeline and merges its findings
	// in before the AST, AI, and reporting stages.
	if !c.Bool("no-dependabot") && workflowFile == "" {
		dependabotFindings, err := runDependabotAnalysis(c, repoLocalPath, cfg, repoURL)
		if err != nil {
			// A malformed or unreadable Dependabot file must not fail the whole
			// scan; the workflow findings are still valid and worth reporting.
			statusf("⚠️  Skipping Dependabot analysis: %v\n", err)
		} else {
			allFindings = append(allFindings, dependabotFindings...)
		}
	}

	// AI agent and MCP configuration is another separate input type, audited
	// through the same rule engine as workflows but with its own rule subset.
	agentFiles := agents()
	if len(agentFiles) > 0 {
		agentFindings, agentErr := runAgentConfigAnalysis(agentFiles, standardRules, cfg)
		if agentErr != nil {
			return agentErr
		}
		allFindings = append(allFindings, agentFindings...)
	}

	astStats := &astutil.Stats{}

	if len(astInsights) > 0 {
		// Filter unreachable findings using AST reachability analysis
		if filteredFindings, suppressed := astutil.FilterFindingsByReachability(astInsights, allFindings); suppressed > 0 {
			statusf("✨ AST Reachability: suppressed %d unreachable findings\n", suppressed)
			allFindings = filteredFindings
			astStats.SuppressedReachability = suppressed
		} else {
			allFindings = filteredFindings
		}

		// Enrich existing findings with AST metadata
		allFindings = astutil.EnrichFindingsWithMetadata(allFindings, astInsights)

		// Generate additional AST-derived findings (e.g., sensitive data flows)
		if astFlowFindings := astutil.GenerateDataFlowFindings(astInsights); len(astFlowFindings) > 0 {
			enabledFlows := filterFindingsByRuleToggle(astFlowFindings, cfg)
			if len(enabledFlows) > 0 {
				allFindings = append(allFindings, enabledFlows...)
				astStats.GeneratedDataFlows = len(enabledFlows)
			}
		}
	}

	// Enhance findings with AI analysis if requested
	allFindings, err = enhanceFindingsWithAI(c, allFindings, workflowFiles)
	if err != nil {
		return err
	}

	// Process results and generate report
	return processAndGenerateReport(allFindings, cfg, outputFormat, outputFile, startTime, len(workflowFiles), len(standardRules), repoLocalPath, repoURL, c.Bool("enable-vuln-intel"), c.Bool("verbose"), astStats, c.String("fail-on"), scanFilters{
		NoIgnores:        c.Bool("no-ignores"),
		BaselinePath:     c.String("baseline"),
		SaveBaselinePath: c.String("save-baseline"),
		Sources:          scanSources(workflowFiles, agentFiles),
	})
}

// scanSources exposes already-loaded file content to inline suppression so it
// does not have to re-read files from disk (or fail for stdin workflows).
func scanSources(workflows []parser.WorkflowFile, agentFiles []agentconfig.File) suppress.Sources {
	sources := make(suppress.Sources, len(workflows)+len(agentFiles))
	for _, workflow := range workflows {
		if workflow.Path != "" {
			sources[workflow.Path] = workflow.Content
		}
	}
	for _, file := range agentFiles {
		if file.Path != "" {
			sources[file.Path] = file.Content
		}
	}
	return sources
}

// shouldIncludeSeverity checks if a finding should be included based on minimum severity
func shouldIncludeSeverity(findingSeverity, minSeverity string) bool {
	findingLevel, ok := constants.SeverityLevels[findingSeverity]
	if !ok {
		return true // Include if severity is unknown
	}

	minLevel, ok := constants.SeverityLevels[minSeverity]
	if !ok {
		return true // Include if min severity is unknown
	}

	return findingLevel >= minLevel
}

func filterFindingsByRuleToggle(findings []rules.Finding, cfg *config.Config) []rules.Finding {
	enabled := make([]rules.Finding, 0, len(findings))
	for _, finding := range findings {
		if cfg.IsRuleEnabled(finding.RuleID) {
			enabled = append(enabled, finding)
		}
	}
	return enabled
}

// analyzeOrganization analyzes all repositories in a GitHub organization
func analyzeOrganization(c *cli.Context, outputFormat, outputFile string) error {
	// Initialize validator and validate inputs
	validator := validation.NewValidator()

	// Validate organization name
	orgName := c.String("organization")
	if orgName == "" {
		return fmt.Errorf("organization name is required")
	}

	// Validate other inputs
	if err := validator.ValidateOutputFormat(outputFormat); err != nil {
		return err
	}

	if err := validator.ValidateOutputFile(outputFile); err != nil {
		return err
	}

	// Load configuration
	cfg, err := loadAndOverrideConfig(c, outputFormat, outputFile)
	if err != nil {
		return err
	}

	// Initialize GitHub client with smart authentication
	token := c.String("token")
	client, authSource := github.NewClientWithSmartAuth(token)

	// Provide feedback about authentication method
	if authSource != "no authentication found" {
		if !c.Bool("no-progress") {
			statusf("🔑 Authentication: Using %s\n", authSource)
		}
	} else {
		if !c.Bool("no-progress") {
			statusf("⚠️  Warning: No GitHub authentication found. Using unauthenticated access (rate limited).\n")
			statusf("   For better performance and private repo access, consider:\n")
			statusf("   - Running 'gh auth login' to authenticate GitHub CLI\n")
			statusf("   - Or setting GITHUB_TOKEN environment variable\n")
			statusf("   - Or using --token flag\n\n")
		}
	}

	// Create organization analyzer
	analyzer := organization.NewAnalyzer(
		client,
		cfg,
		c.Int("max-workers"),
		!c.Bool("no-progress"),
	)

	// Create repository filter
	repoFilter := organization.RepositoryFilter{
		IncludeForks:    c.Bool("include-forks"),
		IncludeArchived: c.Bool("include-archived"),
		IncludePrivate:  c.Bool("include-private"),
		IncludePublic:   c.Bool("include-public"),
		MaxRepos:        c.Int("max-repos"),
		NameFilter:      c.String("repo-filter"),
	}

	// Analyze the organization
	orgResult, err := analyzer.AnalyzeOrganization(c.Context, orgName, repoFilter)
	if orgResult == nil {
		// Provide helpful error messages for common authentication issues
		if strings.Contains(err.Error(), "404 Not Found") {
			return fmt.Errorf(`failed to analyze organization '%s': organization not found or access denied

Possible solutions:
1. Verify the organization name is correct
2. Check if the organization is private and you have access
3. Provide a GitHub token with appropriate permissions:
   - Use flag: --token YOUR_TOKEN
   - Or set environment variable: export GITHUB_TOKEN=YOUR_TOKEN

To create a GitHub token:
   1. Go to https://github.com/settings/tokens
   2. Click "Generate new token" -> "Generate new token (classic)"
   3. Select scopes: 'repo' (for private repos) or 'public_repo' (for public repos)
   4. Copy the token and use it with --token flag

Original error: %s`, orgName, err.Error())
		}
		if strings.Contains(err.Error(), "401 Unauthorized") {
			return fmt.Errorf(`authentication failed: invalid or expired GitHub token

Please check your token and ensure it has the correct permissions:
   - For public repositories: 'public_repo' scope
   - For private repositories: 'repo' scope

Original error: %s`, err.Error())
		}
		if github.IsRateLimitError(err) {
			return fmt.Errorf("GitHub API rate limit exceeded\n\nTip: Authenticate to get a higher rate limit:\n  flowlyt org --token $(gh auth token) ...\n  or set: export GITHUB_TOKEN=$(gh auth token)")
		}
		if strings.Contains(err.Error(), "403 Forbidden") {
			return fmt.Errorf(`access forbidden: token lacks required permissions

Your GitHub token needs additional permissions:
   - For organization access: 'read:org' scope
   - For private repositories: 'repo' scope

Original error: %s`, err.Error())
		}
		return fmt.Errorf("failed to analyze organization: %w", err)
	}

	// Enhance findings with AI analysis if requested
	if c.String("ai") != "" && len(orgResult.RepositoryResults) > 0 {
		if aiErr := enhanceOrgResultsWithAI(c, orgResult); aiErr != nil {
			statusf("⚠️  Warning: AI analysis failed: %v\n", aiErr)
			statusf("   Continuing with original findings...\n")
		}
	}

	// Write partial findings before returning the coverage error to main (stderr, exit 1).
	reportErr := generateOrganizationReport(orgResult, outputFormat, outputFile, c.Bool("summary-only"))
	if err != nil {
		if reportErr != nil {
			// Don't let a closed output pipe turn incomplete coverage into exit 0.
			return fmt.Errorf("%w; failed to write report: %v", err, reportErr)
		}
		return err
	}
	return reportErr
}

// generateOrganizationReport creates and outputs the organization analysis report
func generateOrganizationReport(result *organization.OrganizationResult, outputFormat, outputFile string, summaryOnly bool) error {
	// Machine formats (and an explicit output file) go through the shared
	// report generator so the organization command honors the same flags as
	// a scan: --output-format selects the document and --output-file its
	// destination.
	if outputFormat != constants.OutputFormatCLI || outputFile != "" {
		return report.NewGenerator(organizationScanResult(result, summaryOnly), outputFormat, false, outputFile).Generate()
	}

	fmt.Printf("\n🏢 Organization Analysis Report: %s\n", result.Organization)
	fmt.Printf("📊 Scan duration: %v\n", result.Duration)
	fmt.Printf("📦 Repositories analyzed: %d/%d\n", result.AnalyzedRepositories, result.TotalRepositories)

	if result.SkippedRepositories > 0 {
		fmt.Printf("⚠️  Repositories skipped: %d\n", result.SkippedRepositories)
	}

	// Print summary statistics
	fmt.Printf("\n📈 Summary:\n")
	fmt.Printf("  Total findings: %d\n", result.Summary.TotalFindings)

	if len(result.Summary.FindingsBySeverity) > 0 {
		fmt.Printf("  Findings by severity:\n")
		for severity, count := range result.Summary.FindingsBySeverity {
			fmt.Printf("    %s: %d\n", severity, count)
		}
	}

	if len(result.Summary.RepositoriesByRisk) > 0 {
		fmt.Printf("  Repositories by risk:\n")
		for risk, count := range result.Summary.RepositoriesByRisk {
			fmt.Printf("    %s: %d\n", risk, count)
		}
	}

	if !summaryOnly && len(result.RepositoryResults) > 0 {
		fmt.Printf("\n📁 Repository Results:\n")
		for _, repoResult := range result.RepositoryResults {
			if repoResult.Error != nil {
				fmt.Printf("  ❌ %s: %v\n", repoResult.Repository.FullName, repoResult.Error)
			} else {
				findingsCount := len(repoResult.Findings)
				if findingsCount == 0 {
					fmt.Printf("  ✅ %s: CLEAN (%v)\n", repoResult.Repository.FullName, repoResult.Duration)
				} else {
					fmt.Printf("  🔍 %s: %d findings (%v)\n", repoResult.Repository.FullName, findingsCount, repoResult.Duration)
				}
			}
		}

		fmt.Printf("\n📋 Detailed Findings:\n")
		for _, repoResult := range result.RepositoryResults {
			if len(repoResult.Findings) > 0 {
				fmt.Printf("\n  🔍 %s:\n", repoResult.Repository.FullName)

				// Show detailed findings for this repository
				for i, finding := range repoResult.Findings {
					severityIcon := getSeverityIcon(finding.Severity)
					fmt.Printf("    %s [%d] %s (%s)\n", severityIcon, i+1, finding.RuleName, string(finding.Severity))
					fmt.Printf("      📁 File: %s", finding.FilePath)
					if finding.LineNumber > 0 {
						fmt.Printf(":%d", finding.LineNumber)
					}
					fmt.Printf("\n")
					if finding.JobName != "" {
						fmt.Printf("      💼 Job: %s\n", finding.JobName)
					}
					if finding.StepName != "" {
						fmt.Printf("      📝 Step: %s\n", finding.StepName)
					}
					fmt.Printf("      📋 Description: %s\n", finding.Description)
					if finding.GitHubURL != "" {
						fmt.Printf("      🔗 GitHub: %s\n", finding.GitHubURL)
					}
					fmt.Println()
				}
			}
		}
	}

	if result.Complete() {
		fmt.Printf("\n✨ Organization analysis complete!\n")
	} else {
		fmt.Println("\nOrganization analysis incomplete.")
	}
	return nil
}

// organizationScanResult flattens organization results into the shared report
// shape used by every output format.
func organizationScanResult(result *organization.OrganizationResult, summaryOnly bool) report.ScanResult {
	var findings []rules.Finding
	workflows := 0
	rulesCount := 0
	for _, repoResult := range result.RepositoryResults {
		findings = append(findings, repoResult.Findings...)
		workflows += repoResult.WorkflowsCount
		if repoResult.RulesCount > rulesCount {
			rulesCount = repoResult.RulesCount
		}
	}
	findings = report.DeduplicateFindings(findings)
	summary := report.CalculateSummary(findings)
	if summaryOnly {
		findings = nil
	}

	return report.ScanResult{
		OrganizationCoverage: &report.OrganizationCoverage{
			TotalRepositories:    result.TotalRepositories,
			AnalyzedRepositories: result.AnalyzedRepositories,
			SkippedRepositories:  result.SkippedRepositories,
			Complete:             result.Complete(),
			SummaryOnly:          summaryOnly,
		},
		Repository:     result.Organization,
		ScanTime:       result.ScanTime,
		Duration:       result.Duration,
		WorkflowsCount: workflows,
		RulesCount:     rulesCount,
		Findings:       findings,
		Summary:        summary,
	}
}

// statusf writes a human progress line to stderr so stdout stays reserved for
// the report document, whatever its format.
func statusf(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, format, args...)
}

// enhanceOrgResultsWithAI performs AI analysis on all findings in organization results
func enhanceOrgResultsWithAI(c *cli.Context, orgResult *organization.OrganizationResult) error {
	// Collect all findings from all repositories
	var allFindings []rules.Finding
	for _, repoResult := range orgResult.RepositoryResults {
		allFindings = append(allFindings, repoResult.Findings...)
	}

	if len(allFindings) == 0 {
		return nil // No findings to analyze
	}

	// Enhance findings with AI.
	//
	// Organization results carry findings but not the workflow sources they
	// came from, so no snippet context is available here. The analyzer still
	// runs, with the evidence the findings themselves carry.
	enhancedFindings, err := enhanceFindingsWithAI(c, allFindings, nil)
	if err != nil {
		return err
	}

	// Update the findings back in the repository results
	enhancedIdx := 0
	for i := range orgResult.RepositoryResults {
		repoResult := &orgResult.RepositoryResults[i]
		for j := range repoResult.Findings {
			if enhancedIdx < len(enhancedFindings) {
				repoResult.Findings[j] = enhancedFindings[enhancedIdx]
				enhancedIdx++
			}
		}
	}

	// Recalculate the summary so severity/category counts reflect the
	// AI-enhanced findings (verification may change severity or dismiss findings).
	orgResult.RecalculateSummary()
	return nil
}

// getSeverityIcon returns an appropriate icon for the severity level
func getSeverityIcon(severity rules.Severity) string {
	switch severity {
	case rules.Critical:
		return "🔴"
	case rules.High:
		return "🟠"
	case rules.Medium:
		return "🟡"
	case rules.Low:
		return "🔵"
	case rules.Info:
		return "ℹ️"
	default:
		return "❓"
	}
}

// parseSeverity converts an AI-suggested severity string into the internal
// type. An unrecognized value is rejected rather than defaulted, so a model
// returning free text cannot silently change a finding's severity.
func parseSeverity(s string) (rules.Severity, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return rules.Critical, true
	case "HIGH":
		return rules.High, true
	case "MEDIUM":
		return rules.Medium, true
	case "LOW":
		return rules.Low, true
	case "INFO":
		return rules.Info, true
	default:
		return "", false
	}
}
