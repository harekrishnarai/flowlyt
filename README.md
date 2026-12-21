<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.png">
    <img src="docs/assets/logo-light.png" alt="Flowlyt" width="244">
  </picture>
</h1>

[![Release](https://img.shields.io/github/v/release/harekrishnarai/flowlyt?sort=semver&display_name=release)](https://github.com/harekrishnarai/flowlyt/releases/latest)
[![Security Scan](https://github.com/harekrishnarai/flowlyt/actions/workflows/security-scan.yml/badge.svg?branch=main)](https://github.com/harekrishnarai/flowlyt/actions/workflows/security-scan.yml)
[![Lint](https://github.com/harekrishnarai/flowlyt/actions/workflows/lint.yml/badge.svg?branch=main)](https://github.com/harekrishnarai/flowlyt/actions/workflows/lint.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/harekrishnarai/flowlyt/badge)](https://scorecard.dev/viewer/?uri=github.com/harekrishnarai/flowlyt)
[![Go Version](https://img.shields.io/github/go-mod/go-version/harekrishnarai/flowlyt)](go.mod)
[![License](https://img.shields.io/github/license/harekrishnarai/flowlyt)](LICENSE)

A static security analyzer for GitHub Actions and GitLab CI/CD workflows.

Presented at AppSec Village DEF CON 33 and Black Hat Europe 2025.

## Installation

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
go build -o flowlyt ./cmd/flowlyt
```

## Agent skill

Install the [Flowlyt skill](skills/flowlyt/SKILL.md) in the project you want to review:

```bash
npx skills add harekrishnarai/flowlyt --skill flowlyt
```

Choose Codex, OpenCode or Claude Code in the installer. The skill teaches the agent how to run Flowlyt, triage findings without printing secrets and verify fixes. It does **not** install the scanner or start an MCP server.

Try: “Use Flowlyt to review this checkout. Show the affected files and lines, explain the trust boundary, and ask before editing.”

[Agent setup](https://docs.flowlyt.dev/agents/skill) · [MCP tools](https://docs.flowlyt.dev/agents/mcp) · [Automation](https://docs.flowlyt.dev/agents/automation)

> **Release compatibility:** v2.2.0 supports local workflow scans and JSON reports. Build from `main` for the agent configuration scanner, MCP, stdin, JSONL, baselines and `--fail-on`. Check `flowlyt scan --help` for the capabilities of your installed binary.

## Usage
<img width="2081" height="1210" alt="flowlyt-demo" src="https://github.com/user-attachments/assets/0c1469db-67b0-425c-a142-c7a05f9715f2" />

### Scan a local repository

```bash
flowlyt scan --repo ./my-repo
```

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
# GitHub — via environment variable, gh CLI, or flag
export GITHUB_TOKEN=ghp_your_token
export GITHUB_TOKEN=$(gh auth token)
flowlyt scan --url https://github.com/owner/repo --github-token <your-github-token>

# GitLab
export GITLAB_TOKEN=glpat_your_token
flowlyt scan --platform gitlab --url https://gitlab.com/owner/repo --gitlab-token glpat_your_token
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

### Run as an MCP server

```bash
flowlyt mcp
```

`flowlyt mcp` speaks the Model Context Protocol over stdio
(newline-delimited JSON-RPC 2.0) and exposes three tools: `scan_workflow`,
`scan_repo`, and `list_rules`. Logs go to stderr, so stdout stays a clean
protocol stream.

## How It Works

Flowlyt parses workflow files into an AST, runs a rule engine across the tree
(injection, secrets, supply chain, misconfigurations), then optionally passes
findings through an AI layer for false positive verification. Results are
emitted as text, JSON, or SARIF.

## Features

- 110+ security rules covering injection, secrets, supply chain, and misconfigurations
- AST-based analysis with call graph, reachability, and data flow
- AI-assisted false positive reduction (OpenAI, Gemini, Claude, Grok, Perplexity)
- Context-aware severity adjustment based on workflow type and triggers
- Dependabot configuration auditing (`.github/dependabot.yml`)
- SARIF output for GitHub Security tab integration
- OSV.dev vulnerability intelligence
- Custom rules and policy enforcement
- GitHub Actions and GitLab CI/CD support

## GitHub Actions Integration

```yaml
name: Security Scan
on: [push, pull_request]

jobs:
  security:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read

    steps:
      - uses: actions/checkout@v4

      - name: Run Flowlyt
        uses: harekrishnarai/flowlyt@v2.2.0
        with:
          output-format: 'sarif'
          output-file: 'flowlyt-results.sarif'
          min-severity: 'MEDIUM'
          fail-on-severity: 'HIGH'

      - name: Upload to GitHub Security
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: flowlyt-results.sarif
          category: flowlyt
```

> AI analysis is available via CLI only. Use `--ai` flag for AI-enhanced local scans.

## AI Analysis

Flowlyt supports AI-assisted verification using your own API key (BYOK).

```bash
export AI_API_KEY=your-api-key
flowlyt scan --repo ./my-repo --ai openai
flowlyt scan --repo ./my-repo --ai gemini
flowlyt scan --repo ./my-repo --ai claude
flowlyt scan --repo ./my-repo --ai grok
flowlyt scan --repo ./my-repo --ai perplexity
```

| Provider | Environment Variable | Get Key |
|----------|---------------------|---------|
| OpenAI | `AI_API_KEY` | platform.openai.com/api-keys |
| Gemini | `AI_API_KEY` | aistudio.google.com/app/apikey |
| Claude | `AI_API_KEY` | console.anthropic.com |
| Grok | `AI_API_KEY` | console.x.ai |
| Perplexity | `AI_API_KEY` | perplexity.ai/settings/api |

## Documentation

[Browse the documentation](https://docs.flowlyt.dev) · [Documentation index for agents](https://docs.flowlyt.dev/llms.txt)

| Topic | Path |
|-------|------|
| Quick Start | [docs/guides/quick-start.md](docs/guides/quick-start.md) |
| Installation | [docs/guides/installation.md](docs/guides/installation.md) |
| CLI Reference | [docs/reference/cli-reference.md](docs/reference/cli-reference.md) |
| Configuration | [docs/reference/configuration.md](docs/reference/configuration.md) |
| Security Rules | [docs/reference/security-rules.md](docs/reference/security-rules.md) |
| Custom Rules | [docs/reference/custom-rules.md](docs/reference/custom-rules.md) |
| AI Integration | [docs/features/ai-integration.md](docs/features/ai-integration.md) |
| AST Analysis | [docs/features/ast-analysis.md](docs/features/ast-analysis.md) |
| CI/CD Integration | [docs/integrations/cicd-integration.md](docs/integrations/cicd-integration.md) |
| Architecture | [docs/advanced/architecture.md](docs/advanced/architecture.md) |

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
