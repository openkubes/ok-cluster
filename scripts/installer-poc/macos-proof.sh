#!/usr/bin/env bash
# One-command macOS proof for the Universal Installer PoC (darwin/arm64 or darwin/amd64).
#
#   scripts/installer-poc/macos-proof.sh
#   OK_RUNTIME_BUNDLES=/abs/dir scripts/installer-poc/macos-proof.sh   # with frozen BYOH bundles
#   OK_RUNTIME_REQUIRE_COMPLETE=1 additionally requires BYOH RUNTIME COMPLETE
#
# Phase 1 (build, uses developer tools: Go, git, curl, shasum, Xcode command line
# tools for cc): builds a development OK CLI (-tags okinstallerdev), a runtime tree
# (pinned CPython, OKLab's hash-locked PyYAML, GNU Make built from source, OKLab at
# the pinned commit) and a release signed with an ephemeral key.
# Phase 2 (proof, without developer tools): installs the release with the CLI and
# runs the packaged runtime with a PATH that contains /bin, /usr/sbin, /sbin and a
# few base utilities only, so Python, Make, Git, Go and Docker are absent. Then it
# checks that a tampered installation and a revoked key are refused.
#
# Everything is written below one new directory in $TMPDIR (kept as evidence).
# Nothing is installed into your home directory, no registry is contacted
# except the pinned downloads, and the production trust root is not touched.
set -euo pipefail

OKLAB_COMMIT=ae34ada17af73bbc64f9765c883117beb2b1b57b
OKLAB_TREE=f1665419c89ccebeeb172b2afc2ec8b709462b4d
export OKLAB_COMMIT OKLAB_TREE
PBS_RELEASE=20241219
PBS_PYTHON=3.12.8
MAKE_VERSION=4.4.1
MAKE_SHA256=dd16fb1d67bfab79a72f5e8390735c49e3e8e70b4945a15ab1f81ddb78658fb3

[ "$(uname -s)" = Darwin ] || { echo "this proof is for macOS" >&2; exit 2; }
case "$(uname -m)" in
  arm64) platform=darwin/arm64 triple=aarch64-apple-darwin
         python_sha256=f6a470078ddebdecfc94c8de65d4cab8ac06ef0d78e5388d3499463c0dccca93 ;;
  x86_64) platform=darwin/amd64 triple=x86_64-apple-darwin
          python_sha256=ab7a99c78c8afaf74e4ee2d2c696bb47b08ac76836608279729665a9162feb46 ;;
  *) echo "unsupported architecture $(uname -m)" >&2; exit 2 ;;
esac
for tool in go git curl shasum cc; do
  command -v "$tool" >/dev/null || { echo "phase 1 needs $tool (developer tools are used only to build the proof inputs)" >&2; exit 2; }
done

repo=$(cd "$(dirname "$0")/../.." && pwd -P)
work=$(mktemp -d "${TMPDIR:-/tmp}/ok-installer-proof.XXXXXX")
work=$(cd "$work" && pwd -P)   # macOS TMPDIR ends with "/"; the OCI reference needs a clean path
log="$work/proof.log"
exec > >(tee "$log") 2>&1
echo "== Universal Installer macOS proof ($platform), evidence in $work"
echo "   ok-cluster $(git -C "$repo" rev-parse HEAD) $(git -C "$repo" status --porcelain | wc -l | tr -d ' ') local change(s)"

echo "== Phase 1: build proof inputs"
mkdir -p "$work/poc" "$work/src"
(cd "$repo" && CGO_ENABLED=0 go build -mod=readonly -trimpath -tags okinstallerdev -o "$work/poc/ok" ./cmd/ok \
  && go build -mod=readonly -o "$work/pack" ./scripts/installer-poc/pack)
cd "$work/src"
curl -fsSL -o python.tar.gz \
  "https://github.com/astral-sh/python-build-standalone/releases/download/${PBS_RELEASE}/cpython-${PBS_PYTHON}%2B${PBS_RELEASE}-${triple}-install_only.tar.gz"
echo "${python_sha256}  python.tar.gz" | shasum -a 256 -c -
curl -fsSL -o make.tar.gz "https://ftp.gnu.org/gnu/make/make-${MAKE_VERSION}.tar.gz"
echo "${MAKE_SHA256}  make.tar.gz" | shasum -a 256 -c -
tar -xzf make.tar.gz
(cd "make-${MAKE_VERSION}" && ./configure --quiet --disable-nls --without-guile && sh build.sh >/dev/null)
git init -q oklab && git -C oklab fetch -q --depth 1 https://github.com/openkubes/ok-lab "$OKLAB_COMMIT" \
  && git -C oklab -c advice.detachedHead=false checkout -q FETCH_HEAD
bash "$repo/scripts/installer-poc/build-runtime.sh" "$work/runtime" "$work/src/python.tar.gz" \
  "$work/src/make-${MAKE_VERSION}/make" "$work/src/oklab" ${OK_RUNTIME_BUNDLES:+"$OK_RUNTIME_BUNDLES"} >/dev/null
digest=$("$work/pack" --out "$work/poc/layout" --trust-root "$work/poc/trust-root.json" \
  --oklab-commit "$OKLAB_COMMIT" --tree "$platform=$work/runtime")
cp "$repo/scripts/installer-poc/smoke.sh" "$work/poc/smoke.sh"
echo "   release $digest ($(du -sh "$work/runtime" | cut -f1) runtime)"

echo "== Phase 2: install and run without developer tools"
base="$work/basebin"; mkdir -p "$base"
for tool in head tail mktemp sed dirname readlink uname tr env grep sort printf; do ln -s "/usr/bin/$tool" "$base/$tool"; done
clean() { env -i HOME="$work/home" TMPDIR="$work" XDG_DATA_HOME="$work/data" \
  OK_INSTALLER_DEV_TRUST_ROOT="$work/poc/trust-root.json" PATH="/bin:/usr/sbin:/sbin:$base" "$@"; }
clean "$work/poc/ok" installer pull "oci-layout:$work/poc/layout@$digest"
clean "$work/poc/ok" installer verify "$digest" >/dev/null
release=$(ls -d "$work/data/ok/installer/releases/sha256-"*/darwin-*)
clean sh "$work/poc/smoke.sh" "$release"
echo "== Phase 2: verified runtime start (ok installer run)"
handoff=$(clean "$work/poc/ok" installer run "$digest" python3 -I -B -c \
  'import os; print(os.environ["OK_INSTALLER_HANDOFF"], os.environ["OK_INSTALLER_OKLAB_COMMIT"], os.environ["OK_INSTALLER_TREE_DIGEST"])')
echo "   $handoff"
case "$handoff" in "ok-installer-handoff/v1 $OKLAB_COMMIT sha256:"*) ;; *) echo "FAIL: unexpected handoff" >&2; exit 1 ;; esac
if clean "$work/poc/ok" installer run "$digest" /bin/sh -c true >/dev/null 2>&1; then
  echo "FAIL: a command outside the release was started" >&2; exit 1
fi
echo "   command outside the release: refused"
if [ "${OK_RUNTIME_REQUIRE_COMPLETE:-}" = 1 ]; then
  echo "== Phase 2: complete BYOH runtime (--require-complete, through the verified start)"
  clean "$work/poc/ok" installer run "$digest" python3 -I -B "$release/libexec/operator_artifacts.py" check "$release" --require-complete
fi

echo "== Phase 2: negative checks"
revoked_trust="$work/poc/trust-root-revoked.json"
sed 's/"revoked": false/"revoked": true/' "$work/poc/trust-root.json" > "$revoked_trust"
if env -i HOME="$work/home" XDG_DATA_HOME="$work/data" OK_INSTALLER_DEV_TRUST_ROOT="$revoked_trust" \
     PATH="/bin:/usr/sbin:/sbin:$base" "$work/poc/ok" installer verify "$digest" >/dev/null 2>&1; then
  echo "FAIL: installed release verified with a revoked key" >&2; exit 1
fi
echo "   revoked key: refused"
chmod u+w "$release" "$release/oklab" "$release/oklab/Makefile"
echo "# tampered" >> "$release/oklab/Makefile"
if clean "$work/poc/ok" installer verify "$digest" >/dev/null 2>&1; then
  echo "FAIL: tampered release verified" >&2; exit 1
fi
echo "   tampered runtime: refused"
if clean "$work/poc/ok" installer run "$digest" python3 -c 'print(1)' >/dev/null 2>&1; then
  echo "FAIL: tampered release started" >&2; exit 1
fi
echo "   tampered runtime start: refused"
chmod -R u+w "$work/data"   # leave the evidence directory removable

echo "MACOS PROOF PASS ($platform) - log: $log"
