#!/bin/sh
# Flowlyt installer for macOS and Linux.
#
#   curl -fsSL https://raw.githubusercontent.com/harekrishnarai/flowlyt/main/scripts/install.sh | sh
#
# Environment:
#   FLOWLYT_VERSION  Release tag or version to install (default: latest)
#   FLOWLYT_BIN_DIR  Installation directory (default: $HOME/.local/bin)
#
# The release binary is verified against the published checksums.txt before it
# replaces an existing installation.
set -eu

REPO="harekrishnarai/flowlyt"
API_URL="https://api.github.com/repos/${REPO}/releases/latest"
DOWNLOAD_URL="https://github.com/${REPO}/releases/download"
BIN_NAME="flowlyt"
BIN_DIR="${FLOWLYT_BIN_DIR:-${HOME}/.local/bin}"

say() { printf '%s\n' "$*"; }
fail() {
	printf 'flowlyt: %s\n' "$*" >&2
	exit 1
}
need() { command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"; }

detect_os() {
	case "$(uname -s)" in
	Darwin) printf 'darwin\n' ;;
	Linux) printf 'linux\n' ;;
	*) fail "unsupported operating system: $(uname -s) (use a release binary or Homebrew)" ;;
	esac
}

detect_arch() {
	case "$(uname -m)" in
	x86_64 | amd64) printf 'amd64\n' ;;
	arm64 | aarch64) printf 'arm64\n' ;;
	*) fail "unsupported architecture: $(uname -m)" ;;
	esac
}

need curl
need mktemp
os=$(detect_os)
arch=$(detect_arch)

version="${FLOWLYT_VERSION:-}"
if [ -z "$version" ]; then
	version=$(curl -fsSL "$API_URL" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)
	[ -n "$version" ] || fail "could not determine the latest Flowlyt release; set FLOWLYT_VERSION"
fi
case "$version" in
v*) tag="$version" ;;
*) tag="v$version" ;;
esac

asset="flowlyt-${os}-${arch}"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/flowlyt-install.XXXXXX")
tmpbin="${BIN_DIR}/.${BIN_NAME}.tmp.$$"
trap 'rm -rf "$tmp"; rm -f "$tmpbin"' EXIT HUP INT TERM

say "Downloading Flowlyt ${tag} for ${os}/${arch}..."
curl -fsSL -o "${tmp}/${asset}" "${DOWNLOAD_URL}/${tag}/${asset}" ||
	fail "download failed: ${DOWNLOAD_URL}/${tag}/${asset}"
curl -fsSL -o "${tmp}/checksums.txt" "${DOWNLOAD_URL}/${tag}/checksums.txt" ||
	fail "download failed: ${DOWNLOAD_URL}/${tag}/checksums.txt"

expected=$(awk -v name="$asset" '$NF == name || $NF == "*" name { print $1; exit }' "${tmp}/checksums.txt")
[ -n "$expected" ] || fail "checksums.txt has no entry for ${asset}"

if command -v sha256sum >/dev/null 2>&1; then
	actual=$(sha256sum "${tmp}/${asset}" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
	actual=$(shasum -a 256 "${tmp}/${asset}" | awk '{print $1}')
elif command -v openssl >/dev/null 2>&1; then
	actual=$(openssl dgst -sha256 "${tmp}/${asset}" | awk '{print $NF}')
else
	fail "no SHA-256 tool found (need sha256sum, shasum or openssl)"
fi

[ "$actual" = "$expected" ] ||
	fail "checksum mismatch for ${asset}: expected ${expected}, got ${actual}"

mkdir -p "$BIN_DIR"
cp "${tmp}/${asset}" "$tmpbin"
chmod 0755 "$tmpbin"
mv -f "$tmpbin" "${BIN_DIR}/${BIN_NAME}"

say "Installed flowlyt ${tag} to ${BIN_DIR}/${BIN_NAME}"
case ":${PATH}:" in
*":${BIN_DIR}:"*) ;;
*)
	say "Add ${BIN_DIR} to your PATH, for example:"
	say "  export PATH=\"${BIN_DIR}:\$PATH\""
	;;
esac
say "Next: flowlyt setup"
