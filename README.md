<h1>
  <a href="https://docs.flowlyt.dev">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.png">
      <img src="docs/assets/logo-light.png" alt="Flowlyt" width="244">
    </picture>
  </a>
</h1>

[![Release](https://img.shields.io/github/v/release/harekrishnarai/flowlyt?sort=semver&display_name=release)](https://github.com/harekrishnarai/flowlyt/releases/latest)
[![Security Scan](https://github.com/harekrishnarai/flowlyt/actions/workflows/security-scan.yml/badge.svg?branch=main)](https://github.com/harekrishnarai/flowlyt/actions/workflows/security-scan.yml)
[![Lint](https://github.com/harekrishnarai/flowlyt/actions/workflows/lint.yml/badge.svg?branch=main)](https://github.com/harekrishnarai/flowlyt/actions/workflows/lint.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/harekrishnarai/flowlyt/badge)](https://scorecard.dev/viewer/?uri=github.com/harekrishnarai/flowlyt)
[![Go Version](https://img.shields.io/github/go-mod/go-version/harekrishnarai/flowlyt)](go.mod)
[![License](https://img.shields.io/github/license/harekrishnarai/flowlyt)](LICENSE)

Flowlyt scans GitHub Actions, GitLab CI, MCP manifests and agent instructions for security risks without running your pipelines.

[Install](https://docs.flowlyt.dev/getting-started/installation) · [Quickstart](https://docs.flowlyt.dev/getting-started/quickstart) · [Rules](https://docs.flowlyt.dev/rules/security-rules) · [Agent skill](https://docs.flowlyt.dev/agents/skill) · [CLI reference](https://docs.flowlyt.dev/reference/commands)

Presented at AppSec Village DEF CON 33 and Black Hat Europe 2025.

## Installation

See the [installation guide](https://docs.flowlyt.dev/getting-started/installation) for release binaries, checksum verification, containers and platform requirements. The [quickstart](https://docs.flowlyt.dev/getting-started/quickstart) walks through your first scan and how to verify a fix.

> **Upgrading?** [v2.4.2](CHANGELOG.md#242---2026-12-22) adds directory targets, speeds up repository scans and fixes GitHub Action severity gates. Run `flowlyt --version` to check the binary on your `PATH`, then `flowlyt doctor` after upgrading. [Installation and upgrades](https://docs.flowlyt.dev/getting-started/installation).

### Install script (macOS / Linux)

```bash
curl -fsSL https://raw.githubusercontent.com/harekrishnarai/flowlyt/main/scripts/install.sh | sh
```

The script supports macOS and Linux on `amd64` and `arm64`. It needs `curl`, `mktemp` and one SHA-256 tool (`sha256sum`, `shasum` or `openssl`), downloads the matching release binary and `checksums.txt`, verifies the checksum, and atomically replaces `~/.local/bin/flowlyt` (override with `FLOWLYT_BIN_DIR`). Set `FLOWLYT_VERSION` to pin a release. Continue with [Setup for agents and MCP](#setup-for-agents-and-mcp).

### Homebrew (macOS / Linux)

```bash
brew install harekrishnarai/flowlyt/flowlyt
# or: brew tap harekrishnarai/flowlyt && brew install flowlyt
```

### Go

```bash
go install github.com/harekrishnarai/flowlyt/v2/cmd/flowlyt@latest
```

Or build from source:

```bash
git clone https://github.com/harekrishnarai/flowlyt.git
cd flowlyt
go build -trimpath -o ./bin/flowlyt ./cmd/flowlyt
export PATH="$PWD/bin:$PATH"
flowlyt --help
```

## Setup for agents and MCP

Configure the optional agent skill and MCP server after installing the CLI:

```bash
flowlyt setup        # install the skill and MCP config for detected clients
flowlyt setup --skill --client codex,opencode
flowlyt setup --mcp --dry-run
flowlyt setup --upgrade
```

Supported clients are Codex, OpenCode, Claude Code and Claude Desktop; repeat `--client` or pass a comma-separated list. With no flags, `setup` installs both the skill and MCP configuration and never upgrades implicitly.

Check and maintain the installation:

```bash
flowlyt upgrade --check   # report whether a newer release exists
flowlyt upgrade           # update from the latest verified release
flowlyt info              # build, platform and executable details
flowlyt status            # agent skill and MCP configuration state
flowlyt doctor            # validate the installation (--offline skips the release check)
```

`status` and `doctor` exit `1` when something needs attention; add `--json` for a machine-readable report. On macOS and Linux, the install script is the shortest path:

```bash
curl -fsSL https://raw.githubusercontent.com/harekrishnarai/flowlyt/main/scripts/install.sh | sh
```

See [Agent setup](https://docs.flowlyt.dev/agents/skill) and [MCP tools](https://docs.flowlyt.dev/agents/mcp).

## Agent skill

Install the [Flowlyt skill](skills/flowlyt/SKILL.md) in the project you want to review:

```bash
npx skills add harekrishnarai/flowlyt --skill flowlyt
```

Choose Codex, OpenCode or Claude Code in the installer. The skill teaches the agent how to run Flowlyt, triage findings without printing secrets and verify fixes. It does **not** install the scanner or start an MCP server.

Try: “Use Flowlyt to review this checkout. Show the affected files and lines, explain the trust boundary, and ask before editing.”

[Agent setup](https://docs.flowlyt.dev/agents/skill) · [MCP tools](https://docs.flowlyt.dev/agents/mcp) · [Automation](https://docs.flowlyt.dev/agents/automation)

## Usage
<img width="2081" height="1210" alt="flowlyt-demo" src="https://github.com/user-attachments/assets/0c1469db-67b0-425c-a142-c7a05f9715f2" />

### Scan a local repository

```bash
flowlyt scan                       # Current directory
flowlyt scan . --fail-on HIGH      # Exit 2 for high or critical findings
flowlyt scan --repo ./my-repo
flowlyt scan --help                # All scan flags
```

In a terminal, help, `flowlyt -v` and interactive scans show the version and short Git commit. Use `flowlyt info` for the executable's SHA-256. Redirected `flowlyt --version` stays on one line. Structured reports and MCP never include a banner.

### Scan a single workflow file

```bash
flowlyt scan --workflow .github/workflows/ci.yml
```

Use `-` to read the workflow from stdin:

```bash
cat .github/workflows/ci.yml | flowlyt scan --workflow -
```

### Scan a remote repository

```bash
# For private repositories, supply credentials through your secret manager.
flowlyt scan --url https://github.com/owner/repo
flowlyt scan --platform gitlab --url https://gitlab.com/owner/repo
```

### Scan a specific ref (branch, tag, or commit SHA)

```bash
# Defaults to the repository's default branch when --ref is omitted
flowlyt scan --url https://github.com/owner/repo --ref develop
flowlyt scan --url https://github.com/owner/repo --ref v2.40.0
flowlyt scan --url https://github.com/owner/repo --ref 5c9ec1c5f51d682dbf65b0c16f856d8b9303adff
```

`--branch` is kept as an alias of `--ref` for backward compatibility. Both the
scanned content and the file links in the report use the given ref.

### Output formats

```bash
flowlyt scan --repo ./my-repo --output json --output-file results.json
flowlyt scan --repo ./my-repo --output jsonl --output-file results.jsonl
flowlyt scan --repo ./my-repo --output sarif --output-file results.sarif
```

`json` emits a single document, and `jsonl` emits one JSON object per finding
followed by a summary object. Both carry `"schema_version": "flowlyt.finding.v1"`
so consumers can rely on a versioned envelope.

### Fail the scan on a severity threshold

```bash
flowlyt scan --repo ./my-repo --fail-on HIGH
```

With `--fail-on`, the command exits with code `2` when any finding is at or
above the given severity (`info`, `low`, `medium`, `high`, `critical`). Without
it, findings never change the exit code.

Check stderr for incomplete coverage. If GitHub rate-limits the scan, retry after the quota resets before relying on release, tag or archive checks. The [GitHub Action](https://docs.flowlyt.dev/integrations/github-actions) passes `fail-on-severity` to the CLI and fails on scanner errors even if a previous report exists.

### Run as an MCP server

```bash
flowlyt mcp
```

`flowlyt mcp` speaks the Model Context Protocol over stdio
(newline-delimited JSON-RPC 2.0) and exposes three tools: `scan_workflow`,
`scan_repo`, and `list_rules`. Logs go to stderr, so stdout stays a clean
protocol stream.

## CI and automation

- [GitHub Actions](https://docs.flowlyt.dev/integrations/github-actions) — pin the scanner, gate pull requests and upload SARIF.
- [GitLab CI](https://docs.flowlyt.dev/integrations/gitlab-ci) — scan pipelines and retain reports.
- [Automation](https://docs.flowlyt.dev/agents/automation) — distinguish findings from tool failures and validate JSONL.
- [Optional AI verification](https://docs.flowlyt.dev/integrations/ai-integration) — review data disclosure and provider settings before enabling.

## Documentation

[docs.flowlyt.dev](https://docs.flowlyt.dev) is the guide and reference site. Agents can start with [llms.txt](https://docs.flowlyt.dev/llms.txt) and fetch individual pages as Markdown.

| Task | Guide |
| --- | --- |
| Choose a scan target | [Coverage](https://docs.flowlyt.dev/getting-started/overview) · [Examples](https://docs.flowlyt.dev/reference/scanning-examples) |
| Trace untrusted inputs | [Taint analysis](https://docs.flowlyt.dev/concepts/taint-analysis) · [Security rules](https://docs.flowlyt.dev/rules/security-rules) |
| Configure a project | [Configuration](https://docs.flowlyt.dev/reference/configuration) · [Custom rules](https://docs.flowlyt.dev/rules/custom-rules) |
| Review reports | [Output formats](https://docs.flowlyt.dev/reference/output-formats) · [False positives and baselines](https://docs.flowlyt.dev/reference/false-positives) |
| Scan an organization | [Organization scans](https://docs.flowlyt.dev/governance/organization-scans) · [Policy enforcement](https://docs.flowlyt.dev/governance/policy-enforcement) |
| Diagnose a failed scan | [Troubleshooting](https://docs.flowlyt.dev/reference/troubleshooting) |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## License

Apache License 2.0 — see [LICENSE](LICENSE) for details.

## Contributors

[Hare Krishna Rai](https://www.linkedin.com/in/harekrishnarai/)
[Gaurav Joshi](https://www.linkedin.com/in/gauravjoshii/)
[Chanchal Kalnarayan](https://www.linkedin.com/in/ckalnarayan)
[Prashant Venkatesh](https://www.linkedin.com/in/prashant-venkatesh-99018999/)
[Nandan Gupta](https://www.linkedin.com/in/nandan-gupta-698aa11b)
[Mohd. Arif](https://www.linkedin.com/in/mohd--arif/)

<a href="https://github.com/harekrishnarai/flowlyt/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=harekrishnarai/flowlyt" alt="Contributors" />
</a>
