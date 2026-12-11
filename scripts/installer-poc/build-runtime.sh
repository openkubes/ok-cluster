#!/usr/bin/env bash
# Build one development runtime tree for the Universal Installer proof of
# concept. Inputs are downloaded and checked by the caller (pinned SHA-256):
#   build-runtime.sh OUT PYTHON_TARBALL MAKE_BINARY OKLAB_DIR
# Layout of OUT:
#   bin/python3 -> ../python/bin/python3    relocatable CPython (python-build-standalone)
#   bin/make                                GNU make built from source
#   python/                                 CPython install tree, PyYAML from OKLab's hash lock
#   oklab/                                  OKLab sources (no .git)
#   ok-runtime.json                         component record
set -euo pipefail
out=$1 python_tarball=$2 make_binary=$3 oklab=$4
[ ! -e "$out" ] || { echo "build-runtime: $out exists" >&2; exit 1; }
mkdir -p "$out/bin"
tar -xzf "$python_tarball" -C "$out"            # creates $out/python
ln -s ../python/bin/python3 "$out/bin/python3"
"$out/python/bin/python3" -m pip install --quiet --disable-pip-version-check --no-cache-dir \
  --only-binary=:all: --require-hashes -r "$oklab/lib/requirements.lock"
find "$out/python" -name '__pycache__' -type d -prune -exec rm -rf {} +
# python-build-standalone ships pip and ensurepip; the runtime needs neither.
rm -rf "$out/python/bin/pip"* "$out/python/lib/python3."*/site-packages/pip "$out/python/lib/python3."*/ensurepip
install -m 0755 "$make_binary" "$out/bin/make"
mkdir -p "$out/oklab"
(cd "$oklab" && git archive --format=tar HEAD) | tar -xf - -C "$out/oklab"
commit=$(git -C "$oklab" rev-parse HEAD)
cat > "$out/ok-runtime.json" <<JSON
{"format":"ok-installer-runtime/v0-poc","oklabCommit":"$commit",
 "python":"$("$out/python/bin/python3" -c 'import platform; print(platform.python_version())')",
 "make":"$("$out/bin/make" --version | head -1)"}
JSON
echo "$commit"
