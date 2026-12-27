#!/bin/sh
# OpenKubes CLI installer.
#
#   curl -fsSL https://get.openkubes.ai/ok-cli | sh
#   curl -fsSL https://get.openkubes.ai/ok-cli | sh -s -- --version v1.2.4
#
# Inspect first, then run:
#   curl -fsSLo ok-cli.sh https://get.openkubes.ai/ok-cli && less ok-cli.sh && sh ok-cli.sh
#
# This is a thin bootstrap, not a second installer. It selects the official
# release archive for this machine, checks it and the release's install-ok.sh
# against SHA-256 values pinned below (an independent channel from the release
# download), and then runs install-ok.sh, which verifies the bundle again,
# installs it for the current user under ~/.local and links ~/.local/bin/ok.
# It never needs root, never edits shell startup files and never touches
# installation contexts. Errors end this script only, never the calling shell.

set -u
umask 077

DEFAULT_VERSION=v1.2.4
INSTALLER_VERSION=v1.2.4
RELEASE_BASE=${OK_RELEASE_BASE:-https://github.com/openkubes/ok-cluster/releases/download}

# Pinned SHA-256 values: release -> artifact. Update together with each release.
pinned() {
  case "$1 $2" in
    "v1.2.4 install-ok.sh") echo 9cd062365c0976af73ba05b65a358445bf43abb089a25628c9247395e5c811b6 ;;
    "v1.2.4 darwin-amd64") echo 576e82ebe5df19ec4c0aed5f83b7b2b4fcd8e9b8a76b8d9be99552f9c05cd60e ;;
    "v1.2.4 darwin-arm64") echo b24ffeb9e875587e2950dae22f3a38f4c1e2a4ac4686afffaaa176da28bb2be3 ;;
    "v1.2.4 linux-amd64") echo 0abc7c6de045d681e8ac57676a4aabcfba7bc772198c5fa8025db23cb9551a1c ;;
    "v1.2.4 linux-arm64") echo b084ffae149ada88d426ebf3f524c57c8d670536c4b36d4f923fab69ffac52de ;;
    *) return 1 ;;
  esac
}

stop() { printf 'ok-cli installer: STOP: %s\n' "$*" >&2; exit 1; }
say() { printf 'ok-cli installer: %s\n' "$*"; }

usage() {
  cat <<'EOF'
Usage: sh ok-cli.sh [--version vX.Y.Z] [--sha256 HEX] [--verify-provenance]

  --version vX.Y.Z     install this release (default: OK_VERSION, else the newest pinned release)
  --sha256 HEX         SHA-256 of the archive for a release that is not pinned here,
                       obtained from an independent, trusted channel
  --verify-provenance  also verify the GitHub build attestation (needs the gh CLI)

Homebrew alternative: brew install openkubes/tap/ok
EOF
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  else shasum -a 256 "$1" | awk '{print $1}'; fi
}

fetch() {
  case "$RELEASE_BASE" in
    https://*) curl -fsSL --proto '=https' --proto-redir '=https' -o "$2" "$1" ;;
    file://*) curl -fsSL --proto '=file' -o "$2" "$1" ;;
    *) stop "OK_RELEASE_BASE must start with https:// or file://" ;;
  esac
}

main() {
  version="" expected="" provenance=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --version) [ $# -ge 2 ] || stop "--version needs a value such as v1.2.4"; version=$2; shift 2 ;;
      --version=*) version=${1#*=}; shift ;;
      --sha256) [ $# -ge 2 ] || stop "--sha256 needs a value"; expected=$2; shift 2 ;;
      --sha256=*) expected=${1#*=}; shift ;;
      --verify-provenance) provenance=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) usage >&2; stop "unknown argument: $1" ;;
    esac
  done
  version=${version:-${OK_VERSION:-$DEFAULT_VERSION}}
  case "$version" in v[0-9]*.[0-9]*.[0-9]*) ;; *) stop "version must look like v1.2.4, not '$version'" ;; esac
  case "$version" in *[!A-Za-z0-9.-]*) stop "unsupported characters in version '$version'" ;; esac

  [ "$(id -u)" != 0 ] || stop "run as your own user, not root or sudo. The CLI installs under ~/.local without privileges."
  for tool in curl tar git awk mktemp find diff uname; do
    command -v "$tool" >/dev/null 2>&1 || stop "missing prerequisite '$tool'. Install it, then run this again."
  done
  command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 || stop "install sha256sum or shasum, then run this again."

  case "$(uname -s)" in Linux) os=linux ;; Darwin) os=darwin ;; *) stop "unsupported operating system $(uname -s). Supported: Linux, macOS." ;; esac
  case "$(uname -m)" in x86_64|amd64) arch=amd64 ;; arm64|aarch64) arch=arm64 ;; *) stop "unsupported architecture $(uname -m). Supported: amd64, arm64." ;; esac
  platform=$os-$arch

  if pinned "$version" "$platform" >/dev/null; then
    pin=$(pinned "$version" "$platform")
    if [ -n "$expected" ] && [ "$expected" != "$pin" ]; then stop "--sha256 differs from the value pinned for $version $platform"; fi
    expected=$pin
  elif [ -z "$expected" ]; then
    stop "$version is not pinned in this installer. Use the default release, use Homebrew, or pass --sha256 with the archive checksum from an independent, trusted channel."
  fi
  expected=$(printf '%s' "$expected" | tr 'A-F' 'a-f')
  case "$expected" in *[!0-9a-f]*|"") stop "--sha256 must be 64 hexadecimal characters" ;; esac
  [ ${#expected} -eq 64 ] || stop "--sha256 must be 64 hexadecimal characters"

  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ok-cli.XXXXXX") || stop "cannot create a temporary directory"
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 130' INT TERM HUP
  archive=ok-$version-$platform.tar.gz

  say "Downloading OpenKubes CLI $version for $platform"
  fetch "$RELEASE_BASE/$INSTALLER_VERSION/install-ok.sh" "$tmp/install-ok.sh" || stop "download of install-ok.sh failed. Check your network and try again."
  [ "$(sha256_of "$tmp/install-ok.sh")" = "$(pinned "$INSTALLER_VERSION" install-ok.sh)" ] || stop "install-ok.sh does not match its pinned SHA-256. Nothing was installed."
  fetch "$RELEASE_BASE/$version/$archive" "$tmp/$archive" || stop "download of $archive failed. Check the version and your network."
  actual=$(sha256_of "$tmp/$archive")
  [ "$actual" = "$expected" ] || stop "$archive does not match its expected SHA-256 (got $actual). Nothing was installed."
  say "Checksums verified"

  if [ "$provenance" = 1 ]; then
    command -v gh >/dev/null 2>&1 || stop "--verify-provenance needs the GitHub CLI (gh)."
    gh attestation verify "$tmp/$archive" --repo openkubes/ok-cluster >/dev/null || stop "build provenance verification failed for $archive. Nothing was installed."
    say "Build provenance verified"
  fi

  bindir=$HOME/.local/bin prefix=$HOME/.local/share/ok mode=--link
  if [ -L "$bindir/ok" ]; then
    case "$(readlink "$bindir/ok")" in "$prefix"/ok-*-"$platform"/ok-cluster/.tools/bin/ok) mode=--upgrade ;; esac
  fi
  sh "$tmp/install-ok.sh" --archive "$tmp/$archive" --sha256 "$expected" "$mode" || stop "install-ok.sh stopped; see its message above. Existing installations and contexts are unchanged."
  say "Installation contexts keep their saved runtime bindings."
}

main "$@"
