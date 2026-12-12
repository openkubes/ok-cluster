#!/usr/bin/env bash
# Producer step for one Linux platform of a Universal Installer release: fetch the
# pinned runtime inputs, build GNU Make statically and assemble the BYOH operator
# runtime tree with build-runtime.sh. Used by the GitLab release pipeline; runs on
# a native runner of the target architecture.
#   build-platform.sh OUT OKLAB_DIR [BUNDLES_DIR]
# Environment (all required, pinned by the caller):
#   TRIPLE PYTHON_SHA256 PBS_RELEASE PBS_PYTHON MAKE_VERSION MAKE_SHA256
set -euo pipefail
out=$1 oklab=$2 bundles=${3:-}
: "${TRIPLE:?}" "${PYTHON_SHA256:?}" "${PBS_RELEASE:?}" "${PBS_PYTHON:?}" "${MAKE_VERSION:?}" "${MAKE_SHA256:?}"
[ "$(git -C "$oklab" rev-parse HEAD)" = "${OKLAB_COMMIT:?}" ] || { echo "OKLab is not at $OKLAB_COMMIT" >&2; exit 1; }
src=$(mktemp -d)
curl -fsSL --proto '=https' -o "$src/python.tar.gz" \
  "https://github.com/astral-sh/python-build-standalone/releases/download/${PBS_RELEASE}/cpython-${PBS_PYTHON}%2B${PBS_RELEASE}-${TRIPLE}-install_only.tar.gz"
echo "${PYTHON_SHA256}  $src/python.tar.gz" | sha256sum -c -
curl -fsSL --proto '=https' -o "$src/make.tar.gz" "https://ftp.gnu.org/gnu/make/make-${MAKE_VERSION}.tar.gz"
echo "${MAKE_SHA256}  $src/make.tar.gz" | sha256sum -c -
tar -xzf "$src/make.tar.gz" -C "$src"
# Static, so the runtime does not depend on the build host's glibc version.
(cd "$src/make-${MAKE_VERSION}" && LDFLAGS=-static ./configure --quiet --disable-nls --without-guile && sh build.sh >/dev/null)
bash "$(dirname "$0")/build-runtime.sh" "$out" "$src/python.tar.gz" "$src/make-${MAKE_VERSION}/make" "$oklab" ${bundles:+"$bundles"}
