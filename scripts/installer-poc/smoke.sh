#!/bin/sh
# Run the packaged runtime of an installed development release in a clean
# environment and report which operating-system tools remain prerequisites.
#   env -i HOME=... PATH=<system dirs without dev tools> sh smoke.sh RELEASE_DIR
# Fails if Python, Make, Git, Go or Docker are found on PATH (the proof needs
# their absence) or if the packaged runtime does not work.
set -eu
rel=$1
echo "== Development tools on PATH (must be absent): PATH=$PATH"
absent=yes
for tool in python3 python make git go docker podman pip3; do
  if command -v "$tool" >/dev/null 2>&1; then echo "  PRESENT $tool -> $(command -v "$tool")"; absent=no; else echo "  absent  $tool"; fi
done
[ "$absent" = yes ] || { echo "FAIL: the proof environment still provides development tools" >&2; exit 1; }

PATH="$rel/bin:$PATH"; export PATH
# Release content never writes into the release (as root the read-only tree would not stop it).
PYTHONDONTWRITEBYTECODE=1; export PYTHONDONTWRITEBYTECODE
echo "== Packaged runtime"
cat "$rel/ok-runtime.json"; echo
python3 -B -I -c 'import sys, ssl, yaml, json, hashlib; print("python", sys.version.split()[0], "yaml", yaml.__version__, "prefix", sys.prefix)'
make --version | head -1
echo "== OKLab engine from the release (read-only tree, no network, no cluster)"
make -C "$rel/oklab" --no-print-directory help > "${TMPDIR:-/tmp}/ok-poc-help.txt"
head -3 "${TMPDIR:-/tmp}/ok-poc-help.txt"
scratch=$(mktemp -d)
cp -R "$rel/oklab/." "$scratch/"   # the tests write next to themselves; the release tree stays read-only
chmod -R u+w "$scratch"
(cd "$scratch" && python3 -B tests/test_provision_inputs.py 2>&1 | tail -3)
rm -rf "$scratch"

echo "== BYOH operator artifacts, re-verified offline with OKLab's own checks"
python3 -I -B "$rel/libexec/operator_artifacts.py" check "$rel"

echo "== Remaining operator-machine tools used by OKLab (report only)"
for tool in sh bash ssh ssh-keygen scp openssl curl tar shasum sha256sum gpg kubectl kustomize kind; do
  if command -v "$tool" >/dev/null 2>&1; then echo "  present $tool"; else echo "  missing $tool"; fi
done
echo "SMOKE PASS"
