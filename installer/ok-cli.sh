#!/bin/sh
# OpenKubes installer: ok CLI, signed BYOH runtime and a ready BYOH workspace.
#
#   curl -fsSL https://get.openkubes.ai/ok-cli | sh
#   curl -fsSL https://get.openkubes.ai/ok-cli | sh -s -- --version v1.2.4
#   curl -fsSL https://get.openkubes.ai/ok-cli | sh -s -- --dir ~/openkubes/lab2
#   curl -fsSL https://get.openkubes.ai/ok-cli | sh -s -- --cli-only
#
# Inspect first, then run:
#   curl -fsSLo ok-cli.sh https://get.openkubes.ai/ok-cli && less ok-cli.sh && sh ok-cli.sh
#
# This is a thin bootstrap around the official release artifacts and their own
# installers. It downloads the signed BYOH package for this machine, checks it
# against a SHA-256 pinned below (a channel independent of the download), and
# unpacks it as your workspace. Then the package's own tools do the work:
# cli/install-ok.sh installs or upgrades the ok CLI under ~/.local without root,
# and ./install.sh verifies every package file and loads the signed runtime.
# Installation contexts and their runtime bindings are never touched. Errors end
# this script only, never the calling shell.

set -u
umask 077

DEFAULT_VERSION=v1.2.4
RELEASE_BASE=${OK_RELEASE_BASE:-https://github.com/openkubes/ok-cluster/releases/download}

# Pinned SHA-256 values. Update together with each release.
pinned() {
  case "$1 $2" in
    "v1.2.4 install-ok.sh") echo 9cd062365c0976af73ba05b65a358445bf43abb089a25628c9247395e5c811b6 ;;
    "v1.2.4 cli-darwin-amd64") echo 576e82ebe5df19ec4c0aed5f83b7b2b4fcd8e9b8a76b8d9be99552f9c05cd60e ;;
    "v1.2.4 cli-darwin-arm64") echo b24ffeb9e875587e2950dae22f3a38f4c1e2a4ac4686afffaaa176da28bb2be3 ;;
    "v1.2.4 cli-linux-amd64") echo 0abc7c6de045d681e8ac57676a4aabcfba7bc772198c5fa8025db23cb9551a1c ;;
    "v1.2.4 cli-linux-arm64") echo b084ffae149ada88d426ebf3f524c57c8d670536c4b36d4f923fab69ffac52de ;;
    "v1.2.4 byoh-darwin-arm64") echo cac1a23d13f7dd46c91d0341683c7a6820578dff2d9c608c6d5f120db5a0d702 ;;
    "v1.2.4 byoh-linux-amd64") echo ea6ded459c1354363138ca2cf5725dcabe79edcd37cdaf6c7e4be3f7aa9cfb66 ;;
    "v1.2.4 byoh-linux-arm64") echo e7aeeea80bfc95e48eaca7980a9781a31a9a1d178a6b57b6393542050db4398c ;;
    *) return 1 ;;
  esac
}

stop() { printf 'ok-cli installer: STOP: %s\n' "$*" >&2; exit 1; }
say() { printf 'ok-cli installer: %s\n' "$*"; }

usage() {
  cat <<'EOF'
Usage: sh ok-cli.sh [--version vX.Y.Z] [--dir PATH] [--cli-only] [--sha256 HEX] [--verify-provenance]

  (default)            ok CLI, signed BYOH runtime and a workspace in ~/openkubes/byoh-<version>
  --version vX.Y.Z     install this release (default: OK_VERSION, else the newest pinned release)
  --dir PATH           create the workspace here instead (a new path)
  --cli-only           install only the ok CLI
  --sha256 HEX         with --cli-only: archive SHA-256 for a release not pinned here,
                       obtained from an independent, trusted channel
  --verify-provenance  with --cli-only: also verify the GitHub build attestation (needs gh)

Homebrew alternative for the CLI: brew install openkubes/tap/ok
EOF
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  else shasum -a 256 "$1" | awk '{print $1}'; fi
}

fetch() {
  case "$RELEASE_BASE" in
    https://*) curl -fSL --progress-bar --proto '=https' --proto-redir '=https' -o "$2" "$1" ;;
    file://*) curl -fsSL --proto '=file' -o "$2" "$1" ;;
    *) stop "OK_RELEASE_BASE must start with https:// or file://" ;;
  esac
}

# Install or upgrade the CLI with the release's own install-ok.sh.
install_cli() { # installer archive sha256
  bindir=$HOME/.local/bin prefix=$HOME/.local/share/ok mode=--link
  if [ -L "$bindir/ok" ]; then
    case "$(readlink "$bindir/ok")" in "$prefix"/ok-*-"$platform"/ok-cluster/.tools/bin/ok) mode=--upgrade ;; esac
  fi
  sh "$1" --archive "$2" --sha256 "$3" "$mode" || stop "install-ok.sh stopped; see its message above. Existing installations and contexts are unchanged."
}

main() {
  version="" expected="" provenance=0 cli_only=0 dir=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --version) [ $# -ge 2 ] || stop "--version needs a value such as v1.2.4"; version=$2; shift 2 ;;
      --version=*) version=${1#*=}; shift ;;
      --dir) [ $# -ge 2 ] || stop "--dir needs a path"; dir=$2; shift 2 ;;
      --dir=*) dir=${1#*=}; shift ;;
      --cli-only) cli_only=1; shift ;;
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
  if [ "$cli_only" = 0 ] && { [ -n "$expected" ] || [ "$provenance" = 1 ]; }; then
    stop "--sha256 and --verify-provenance apply to --cli-only"
  fi

  [ "$(id -u)" != 0 ] || stop "run as your own user, not root or sudo. Everything installs under your home directory."
  for tool in curl tar git awk mktemp find diff uname cmp; do
    command -v "$tool" >/dev/null 2>&1 || stop "missing prerequisite '$tool'. Install it, then run this again."
  done
  command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 || stop "install sha256sum or shasum, then run this again."

  case "$(uname -s)" in Linux) os=linux ;; Darwin) os=darwin ;; *) stop "unsupported operating system $(uname -s). Supported: Linux, macOS." ;; esac
  case "$(uname -m)" in x86_64|amd64) arch=amd64 ;; arm64|aarch64) arch=arm64 ;; *) stop "unsupported architecture $(uname -m). Supported: amd64, arm64." ;; esac
  platform=$os-$arch

  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ok-cli.XXXXXX") || stop "cannot create a temporary directory"
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 130' INT TERM HUP

  if [ "$cli_only" = 1 ]; then
    if pinned "$version" "cli-$platform" >/dev/null; then
      pin=$(pinned "$version" "cli-$platform")
      [ -z "$expected" ] || [ "$expected" = "$pin" ] || stop "--sha256 differs from the value pinned for $version $platform"
      expected=$pin
    elif [ -z "$expected" ]; then
      stop "$version is not pinned in this installer. Use the default release, use Homebrew, or pass --sha256 with the archive checksum from an independent, trusted channel."
    fi
    expected=$(printf '%s' "$expected" | tr 'A-F' 'a-f')
    case "$expected" in *[!0-9a-f]*|"") stop "--sha256 must be 64 hexadecimal characters" ;; esac
    [ ${#expected} -eq 64 ] || stop "--sha256 must be 64 hexadecimal characters"
    archive=ok-$version-$platform.tar.gz
    say "Downloading the ok CLI $version for $platform"
    fetch "$RELEASE_BASE/$DEFAULT_VERSION/install-ok.sh" "$tmp/install-ok.sh" || stop "download of install-ok.sh failed. Check your network and try again."
    [ "$(sha256_of "$tmp/install-ok.sh")" = "$(pinned "$DEFAULT_VERSION" install-ok.sh)" ] || stop "install-ok.sh does not match its pinned SHA-256. Nothing was installed."
    fetch "$RELEASE_BASE/$version/$archive" "$tmp/$archive" || stop "download of $archive failed. Check the version and your network."
    actual=$(sha256_of "$tmp/$archive")
    [ "$actual" = "$expected" ] || stop "$archive does not match its expected SHA-256 (got $actual). Nothing was installed."
    if [ "$provenance" = 1 ]; then
      command -v gh >/dev/null 2>&1 || stop "--verify-provenance needs the GitHub CLI (gh)."
      gh attestation verify "$tmp/$archive" --repo openkubes/ok-cluster >/dev/null || stop "build provenance verification failed for $archive. Nothing was installed."
      say "Build provenance verified"
    fi
    say "Checksums verified"
    install_cli "$tmp/install-ok.sh" "$tmp/$archive" "$expected"
    say "Installation contexts keep their saved runtime bindings."
    return 0
  fi

  if ! pinned "$version" "byoh-$platform" >/dev/null; then
    [ "$platform" != darwin-amd64 ] || stop "the BYOH runtime supports Apple Silicon, Linux amd64 and Linux arm64. On this Intel Mac, use --cli-only."
    stop "$version has no pinned BYOH package for $platform in this installer. Use the default release."
  fi
  for tool in make python3 ruby ssh ssh-keygen jq; do
    command -v "$tool" >/dev/null 2>&1 || stop "missing prerequisite '$tool' for the BYOH tools. Install it, then run this again."
  done
  ruby -rpsych -e 'exit 0' >/dev/null 2>&1 || stop "Ruby with its standard Psych library is required."

  dir=${dir:-$HOME/openkubes/byoh-$version}
  case "$dir" in "~"/*) dir=$HOME/${dir#\~/} ;; /*) ;; *) dir=$(pwd)/$dir ;; esac
  package=openkubes-byoh-$version-$platform.tar.gz
  pin=$(pinned "$version" "byoh-$platform")

  say "Downloading OpenKubes BYOH $version for $platform"
  fetch "$RELEASE_BASE/$version/$package" "$tmp/$package" || stop "download of $package failed. Check your network and try again."
  actual=$(sha256_of "$tmp/$package")
  [ "$actual" = "$pin" ] || stop "$package does not match its pinned SHA-256 (got $actual). Nothing was installed."
  say "Package checksum verified"
  mkdir "$tmp/pkg" && tar -xzf "$tmp/$package" -C "$tmp/pkg" --strip-components=1 || stop "cannot unpack $package"

  if [ -e "$dir" ] || [ -L "$dir" ]; then
    [ -d "$dir" ] && [ ! -L "$dir" ] && [ -f "$dir/SHA256SUMS" ] && cmp -s "$dir/SHA256SUMS" "$tmp/pkg/SHA256SUMS" ||
      stop "$dir already exists and is not this $version workspace. Choose another location with --dir."
    say "Using the existing $version workspace at $dir; your files are kept"
  else
    mkdir -p "$(dirname "$dir")" && mv "$tmp/pkg" "$dir" || stop "cannot create $dir"
    say "Created the workspace $dir"
  fi

  [ "$(sha256_of "$dir/cli/install-ok.sh")" = "$(pinned "$version" install-ok.sh)" ] || stop "$dir/cli/install-ok.sh does not match its pinned SHA-256."
  install_cli "$dir/cli/install-ok.sh" "$dir/cli/ok-$version-$platform.tar.gz" "$(pinned "$version" "cli-$platform")"
  (cd "$dir" && ./install.sh) || stop "./install.sh stopped; see its message above. Installation contexts are unchanged."

  cat <<EOF

OpenKubes BYOH $version is ready. Next:

  cd $dir
  export PATH="\$HOME/.local/bin:\$PATH"
  test -f hosts.yaml || cp hosts.yaml.tpl hosts.yaml
  nano hosts.yaml          (enter the IP addresses of your servers)
  make discover
  make ready
  ok init --context first-byoh --inventory ./out/first-byoh/hosts.yaml --file ./out/first-byoh/installation.json
  ok up

Step-by-step guide: https://trainer.openkubes.org
EOF
}

main "$@"
