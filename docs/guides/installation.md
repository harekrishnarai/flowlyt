# Installation & Quick Start

Choose one installation method. See the [installation guide](https://docs.flowlyt.dev/getting-started/installation) for release assets, SHA-256 checks, signature verification and platform support. The release binaries are standalone executables, not tar archives.

## Install Flowlyt

### macOS or Linux

```sh
curl -fsSL https://raw.githubusercontent.com/harekrishnarai/flowlyt/main/scripts/install.sh | sh
```

The installer verifies the downloaded binary against the release checksums. It installs to `~/.local/bin` unless you set `FLOWLYT_BIN_DIR`. Add the install directory to `PATH`. To pin a published version, set `FLOWLYT_VERSION` on the `sh` command.

### Homebrew

```sh
brew install harekrishnarai/flowlyt/flowlyt
```

For an existing installation, use `brew update && brew upgrade harekrishnarai/flowlyt/flowlyt`. `brew update` alone refreshes the catalog, not the installed binary.

### Go 1.26 or newer

```sh
go install github.com/harekrishnarai/flowlyt/v2/cmd/flowlyt@latest
```

Use the directory printed by `go env GOBIN`, or `$(go env GOPATH)/bin` if it is empty. From a source checkout, build with `go build -trimpath -o ./bin/flowlyt ./cmd/flowlyt`.

### Docker

Mount your checkout read-only. The container does not see host files by default.

```sh
docker run --rm -v "$PWD:/repo:ro" ghcr.io/harekrishnarai/flowlyt:latest scan --repo /repo
```

## Verify the installation

```sh
flowlyt --version
flowlyt info
flowlyt doctor --offline
flowlyt scan --help
```

Starting with v2.4.2, interactive help, version and CLI scans show the version and Git commit. `flowlyt info` also shows the executable SHA-256. If an older version runs, check `type -a flowlyt` and restart your agent after upgrading.

## Scan a checkout

```sh
flowlyt scan --repo .
flowlyt scan --repo . --platform gitlab
flowlyt scan --workflow .github/workflows/ci.yml
flowlyt scan --workflow - < .github/workflows/ci.yml
```

With v2.4.2, `flowlyt scan` and `flowlyt scan .` also scan the current repository. Choose a single target. Repository scans include agent configuration; single-file scans do not. Select rules in [configuration](https://docs.flowlyt.dev/reference/configuration), not with `--enable-rules` or `--disable-rules`.

## Automate a check

```sh
flowlyt scan --repo . --output json --output-file flowlyt.json --fail-on HIGH
```

Exit `2` indicates a reported high or critical finding. Exit `1` means the scan failed. Exit `0` means no reported finding met the threshold, not that every check ran. Keep stderr separate and investigate warnings about incomplete coverage. Treat reports as sensitive.

For agents, preview `flowlyt setup --dry-run` before installing the [skill](https://docs.flowlyt.dev/agents/skill) or configuring [MCP](https://docs.flowlyt.dev/agents/mcp). See [troubleshooting](https://docs.flowlyt.dev/reference/troubleshooting) for installation and scan errors.
