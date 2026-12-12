#!/usr/bin/env bash
# Build the BYOH operator runtime tree of a Universal Installer release for
# this platform. Inputs are downloaded and checked by the caller (pinned SHA-256):
#   build-runtime.sh OUT PYTHON_TARBALL MAKE_BINARY OKLAB_DIR [BUNDLES_DIR]
# BUNDLES_DIR optionally holds frozen BYOH bundles named by their lock stem
# (OKLab mgmt/artifacts layout); each is accepted only by OKLab's offline verify.
# Layout of OUT:
#   bin/python3 -> ../python/bin/python3    relocatable CPython (python-build-standalone)
#   bin/make                                GNU make built from source
#   python/                                 CPython install tree (with ensurepip for OKLab's .venv)
#   oklab/                                  OKLab sources (no .git) and .oklab-commit
#   artifacts/tools/                        operator tool archives, verified by OKLab against tools.env
#   artifacts/python/wheels/                wheels of OKLab's lib/requirements.lock (hash-locked)
#   artifacts/byoh/<lock stem>/             frozen BYOH bundles, when supplied
#   libexec/operator_artifacts.py           offline re-verification (ok-runtime check)
#   ok-runtime.json                         component record (ok-installer-runtime/v1)
set -euo pipefail
out=$1 python_tarball=$2 make_binary=$3 oklab=$4 bundles=${5:-}
[ ! -e "$out" ] || { echo "build-runtime: $out exists" >&2; exit 1; }
mkdir -p "$out/bin"
tar -xzf "$python_tarball" -C "$out"            # creates $out/python
chmod -R go-w "$out/python"   # some upstream files are group-writable; venv copies them and OKLab refuses that
ln -s ../python/bin/python3 "$out/bin/python3"
"$out/python/bin/python3" -m pip install --quiet --disable-pip-version-check --no-cache-dir \
  --only-binary=:all: --require-hashes -r "$oklab/lib/requirements.lock"
find "$out/python" -name '__pycache__' -type d -prune -exec rm -rf {} +
# OKLab make init builds its .venv with 'python -m venv' (ensurepip) and pip, so both stay.
install -m 0755 "$make_binary" "$out/bin/make"
mkdir -p "$out/libexec" && install -m 0644 "$(dirname "$0")/operator_artifacts.py" "$out/libexec/operator_artifacts.py"
mkdir -p "$out/oklab"
(cd "$oklab" && git archive --format=tar HEAD) | tar -xf - -C "$out/oklab"
commit=$(git -C "$oklab" rev-parse HEAD)
# Pinned OKLab: the exact commit (and, when given, its tree), never a branch.
[ -z "${OKLAB_COMMIT:-}" ] || [ "$commit" = "$OKLAB_COMMIT" ] || { echo "build-runtime: OKLab is $commit, not $OKLAB_COMMIT" >&2; exit 1; }
[ -z "${OKLAB_TREE:-}" ] || [ "$(git -C "$oklab" rev-parse 'HEAD^{tree}')" = "$OKLAB_TREE" ] || { echo "build-runtime: OKLab tree differs from $OKLAB_TREE" >&2; exit 1; }
echo "$commit" > "$out/oklab/.oklab-commit"
# macOS python-build-standalone has no CA store of its own; use pip's bundled one for the producer downloads.
SSL_CERT_FILE=${SSL_CERT_FILE:-$("$out/python/bin/python3" -c 'from pip._vendor import certifi; print(certifi.where())')} \
  "$out/python/bin/python3" -I -B "$out/libexec/operator_artifacts.py" collect "$out" ${bundles:+"$bundles"}
find "$out/python" -name '__pycache__' -type d -prune -exec rm -rf {} +
# Ship the interpreter's bytecode (hash-based, never re-validated against mtimes): a Python started
# without -B, or with -I (which ignores PYTHONDONTWRITEBYTECODE), then finds valid caches and has nothing
# to write. Without them a run as root would write into the read-only release and invalidate its tree.
"$out/python/bin/python3" -I -B -m compileall -f -q -j 0 --invalidation-mode unchecked-hash "$out/python/lib/python3."* >/dev/null
echo "$commit"
