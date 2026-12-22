# Releasing Flowlyt

Release workflow: [`.github/workflows/release.yml`](.github/workflows/release.yml). It runs on a `v*` tag push, so a tag is a release.

## v2.4.2 checklist

### Before tagging

- [ ] Check that `HOMEBREW_TAP_TOKEN` is available to the `release` job and grants `contents: write` on `harekrishnarai/homebrew-flowlyt`. A missing token skips the formula update without failing the job.
- [ ] Merge the release PR to `main` after review. Do not tag a branch or a merge commit that is not on `main`.
- [ ] Confirm `AppVersion` in [`pkg/constants/constants.go`](pkg/constants/constants.go) is `2.4.2` and `go run ./cmd/flowlyt --version | cat` prints `flowlyt version 2.4.2`. The release workflow fails when the source version does not match the tag.
- [ ] Confirm `CHANGELOG.md` has a `## [2.4.2] - YYYY-MM-DD` section with the release date. The workflow copies it into the release notes and fails when it is missing or empty.
- [ ] Prepare the docs branch for 2.4.2. Run `mint validate` and `mint broken-links`. Do not publish download instructions before the assets exist.
- [ ] Run `gofmt -l` on changed Go files, `go vet ./...` and `go test ./... -race`.

### Tag and release

Tag a signed commit on `main` with a signed, annotated tag:

```bash
git checkout main
git pull --ff-only
git log -1 --show-signature
git tag -s v2.4.2 -m "Flowlyt v2.4.2"
git push origin v2.4.2
```

Watch the Release workflow and stop on the first failure. The `release` environment may require an approval before the jobs start:

```bash
run_id=$(gh run list --workflow release.yml --limit 1 --json databaseId --jq '.[0].databaseId')
gh run watch "$run_id" --exit-status
```

The workflow builds and signs five binaries (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`), publishes the multi-platform container image, then creates the GitHub release and updates the Homebrew formula.

### Verify assets

- [ ] GitHub release `v2.4.2` exists with `flowlyt-*` binaries, `checksums.txt`, a `.sigstore.json` bundle, a `.sig` and a `.pem` for each binary.
- [ ] Checksums match a downloaded asset:
      `gh release download v2.4.2 --pattern flowlyt-linux-amd64 --pattern flowlyt-linux-amd64.sigstore.json --pattern checksums.txt && sha256sum --check --ignore-missing checksums.txt`
- [ ] Signatures verify with the tag identity:
      `cosign verify-blob --bundle flowlyt-linux-amd64.sigstore.json --certificate-identity 'https://github.com/harekrishnarai/flowlyt/.github/workflows/release.yml@refs/tags/v2.4.2' --certificate-oidc-issuer https://token.actions.githubusercontent.com flowlyt-linux-amd64`
- [ ] Container: the index lists `linux/amd64` and `linux/arm64` (`docker buildx imagetools inspect ghcr.io/harekrishnarai/flowlyt:2.4.2`), `docker run --rm ghcr.io/harekrishnarai/flowlyt:2.4.2 --version` prints 2.4.2 on a matching host, and the signed index verifies with `cosign verify` using the same tag identity.
- [ ] Homebrew: `brew update && brew upgrade harekrishnarai/flowlyt/flowlyt && flowlyt --version`.
- [ ] Upgrade path: `FLOWLYT_VERSION=v2.4.2 sh scripts/install.sh` and `flowlyt upgrade --check` agree on 2.4.2.
- [ ] Run `flowlyt doctor`, publish the verified docs, and check the website install commands.
