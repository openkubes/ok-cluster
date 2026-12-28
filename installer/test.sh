#!/bin/sh
# Tests for the get.openkubes.ai installer candidate.
#
#   sh installer/test.sh                  worker routes and offline installer checks
#   OK_TEST_MIRROR=/path sh installer/test.sh
#                                         also end-to-end installs from a local release mirror
#                                         (<mirror>/v1.2.4/: install-ok.sh, ok-v1.2.4-<platform>.tar.gz,
#                                          openkubes-byoh-v1.2.4-<platform>.tar.gz;
#                                          optional <mirror>/v1.2.3/ok-v1.2.3-<platform>.tar.gz for the upgrade test)
# Run as a normal user. Every case uses its own temporary HOME and a timeout.
set -u
here=$(cd "$(dirname "$0")" && pwd)
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "ok   $*"; }
no() { fail=$((fail + 1)); echo "FAIL $*"; }
check() { name=$1; shift; if "$@"; then ok "$name"; else no "$name"; fi; }

# 1. Worker: existing endpoint unchanged, /ok-cli added and hash-checked (upstream simulated).
node --input-type=module -e '
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
const here = "'"$here"'";
const sha = b => createHash("sha256").update(b).digest("hex");
const console_ = readFileSync(here + "/testdata/console-preview-9030a5f.sh");
const okcli = readFileSync(here + "/ok-cli.sh");
const okconsole = readFileSync(here + "/testdata/ok-console-87e2332.sh");
let upstream = {};
globalThis.fetch = async u => upstream[u] ? new Response(upstream[u]) : new Response("nope", { status: 404 });
const { default: worker } = await import(here + "/worker.js");
const src = readFileSync(here + "/worker.js", "utf8");
const urls = [...src.matchAll(/url: ("[^"]+"(?:\s*\+\s*"[^"]+")*)/g)].map(m => eval(m[1]));
upstream = { [urls[0]]: console_, [urls[1]]: okcli, [urls[2]]: okconsole };
const call = (m, p) => worker.fetch(new Request("https://get.openkubes.ai" + p, { method: m }));
const r1 = await call("GET", "/"), b1 = Buffer.from(await r1.arrayBuffer());
const r2 = await call("GET", "/ok-cli"), b2 = Buffer.from(await r2.arrayBuffer());
const checks = {
  "worker pins the deployed Console script commit": urls[0].includes("/ok-console/9030a5f954cef63f810797fdeb9b020374a6182b/scripts/install-community-preview.sh"),
  "GET / unchanged (live sha256 f75895f9...)": r1.status === 200 && sha(b1) === "f75895f9eee69b97ca4930286fcd6a6cdb9ddf23b1f26e1751e3d1627044de75",
  "GET / headers unchanged": r1.headers.get("content-type") === "text/x-shellscript; charset=utf-8" && r1.headers.get("cache-control") === "public, max-age=300" && r1.headers.get("x-content-type-options") === "nosniff",
  "GET /?query still served": (await call("GET", "/?x=1")).status === 200,
  "worker pin equals installer/ok-cli.sh": src.includes(sha(okcli)),
  "GET /ok-cli serves installer/ok-cli.sh": r2.status === 200 && b2.equals(okcli),
  "GET /ok-console serves the pinned ok-console installer": (await (async r => r.status === 200 && Buffer.from(await r.arrayBuffer()).equals(okconsole))(await call("GET", "/ok-console"))) && src.includes(sha(okconsole)) && urls[2].includes("/ok-console/87e233228d25f25d708f7bbf8c062d49302f44fe/installer/ok-console.sh"),
  "HEAD / stays 404": (await call("HEAD", "/")).status === 404,
  "POST /ok-cli is 404": (await call("POST", "/ok-cli")).status === 404,
  "unknown path is 404 Not found": (await (await call("GET", "/console")).text()) === "Not found",
};
upstream[urls[1]] = Buffer.concat([okcli, Buffer.from("\n")]);
checks["changed upstream /ok-cli is refused (502)"] = (await call("GET", "/ok-cli")).status === 502;
upstream[urls[2]] = Buffer.concat([okconsole, Buffer.from("#")]);
checks["changed upstream /ok-console is refused (502)"] = (await call("GET", "/ok-console")).status === 502;
delete upstream[urls[0]];
checks["missing upstream / gives 502 as before"] = (await call("GET", "/")).status === 502;
for (const [k, v] of Object.entries(checks)) console.log((v ? "ok   " : "FAIL ") + k);
' > "${TMPDIR:-/tmp}/okcli-worker.$$" 2>&1
while IFS= read -r line; do case "$line" in "ok   "*) pass=$((pass + 1)) ;; *) fail=$((fail + 1)) ;; esac; echo "$line"; done < "${TMPDIR:-/tmp}/okcli-worker.$$"
rm -f "${TMPDIR:-/tmp}/okcli-worker.$$"

# 2. Installer behaviour without network.
check "shell syntax" sh -n "$here/ok-cli.sh"
out=$(sh -c 'sh "$1" --cli-only --version v9.9.9 2>&1; echo "parent continues"' _ "$here/ok-cli.sh")
check "cli-only: unpinned version stops with guidance" sh -c 'case "$1" in *"not pinned"*"Homebrew"*) exit 0;; esac; exit 1' _ "$out"
check "a STOP never ends the calling shell" sh -c 'case "$1" in *"parent continues"*) exit 0;; esac; exit 1' _ "$out"
out=$(sh "$here/ok-cli.sh" --version v9.9.9 2>&1)
check "byoh: unpinned version stops" sh -c 'case "$1" in *"no pinned BYOH package"*) exit 0;; esac; exit 1' _ "$out"
out=$(sh "$here/ok-cli.sh" --sha256 abc 2>&1)
check "--sha256 only with --cli-only" sh -c 'case "$1" in *"apply to --cli-only"*) exit 0;; esac; exit 1' _ "$out"
out=$(sh -c 'cat "$1" | sh -s -- --bogus 2>&1; echo "parent continues"' _ "$here/ok-cli.sh")
check "piped run: bad argument stops, caller continues" sh -c 'case "$1" in *"unknown argument"*"parent continues"*) exit 0;; esac; exit 1' _ "$out"
out=$(OK_RELEASE_BASE=http://example.invalid sh "$here/ok-cli.sh" 2>&1)
check "plain http mirrors are refused" sh -c 'case "$1" in *"must start with https:// or file://"*) exit 0;; esac; exit 1' _ "$out"
check "--help works" sh -c 'sh "$1" --help >/dev/null' _ "$here/ok-cli.sh"

# 3. End-to-end from a local mirror of the official release assets.
if [ -n "${OK_TEST_MIRROR:-}" ]; then
  case "$(uname -s)-$(uname -m)" in Linux-x86_64) platform=linux-amd64 ;; Linux-aarch64) platform=linux-arm64 ;; Darwin-arm64) platform=darwin-arm64 ;; Darwin-x86_64) platform=darwin-amd64 ;; esac
  run() { home=$1; shift; (cd "$home" && HOME=$home PATH="$home/.local/bin:/usr/bin:/bin:/usr/local/bin" OK_RELEASE_BASE="file://$OK_TEST_MIRROR" timeout 600 sh "$here/ok-cli.sh" "$@"); }
  quiet() { run "$@" >/dev/null 2>&1; }
  has() { case "$1" in *"$2"*) return 0;; esac; return 1; }

  # Default: complete BYOH environment.
  h=$(mktemp -d)
  out=$(run "$h" 2>&1); rc=$?
  check "default install succeeds" test "$rc" -eq 0
  w=$h/openkubes/byoh-v1.2.4
  check "workspace has Makefile, quickstart and hosts template" sh -c 'test -f "$1/Makefile" && test -f "$1/quickstart.py" && test -f "$1/hosts.yaml.tpl" && test -f "$1/upgrade-check.yaml" && test -f "$1/release.digest"' _ "$w"
  check "ok CLI v1.2.4 active" sh -c '[ "$("$1/.local/bin/ok" version)" = "v1.2.4 1f38b2da92275930a4aea453ae4cfb96a0e95d36" ]' _ "$h"
  check "signed runtime verified by install.sh" has "$out" "Verified OpenKubes distribution v1.2.4"
  check "runtime verifies again" sh -c 'cd "$2" && HOME=$1 "$1/.local/bin/ok" installer verify "$(cat release.digest)" >/dev/null' _ "$h" "$w"
  check "next steps are printed" has "$out" "make ready"
  echo 'format: changed by user' > "$w/hosts.yaml"
  out=$(run "$h" 2>&1); rc=$?
  check "repeat run reuses the workspace" sh -c '[ "$1" -eq 0 ] && case "$2" in *"Using the existing v1.2.4 workspace"*) exit 0;; esac; exit 1' _ "$rc" "$out"
  check "repeat run keeps the user's hosts.yaml" grep -q 'changed by user' "$w/hosts.yaml"
  mkdir "$h/foreign"
  out=$(run "$h" --dir "$h/foreign" 2>&1)
  check "a foreign existing directory is refused" has "$out" "already exists and is not this v1.2.4 workspace"
  check "--dir creates a second workspace" quiet "$h" --dir "$h/openkubes/lab2"
  check "second workspace is complete" test -f "$h/openkubes/lab2/Makefile"
  rm -rf "$h"

  # Tampering: nothing is installed.
  t=$(mktemp -d); mkdir -p "$t/v1.2.4"
  cp "$OK_TEST_MIRROR/v1.2.4/openkubes-byoh-v1.2.4-$platform.tar.gz" "$t/v1.2.4/"; printf 'x' >> "$t/v1.2.4/openkubes-byoh-v1.2.4-$platform.tar.gz"
  h=$(mktemp -d)
  out=$(cd "$h" && HOME=$h OK_RELEASE_BASE="file://$t" timeout 300 sh "$here/ok-cli.sh" 2>&1)
  check "tampered BYOH package stops" has "$out" "does not match its pinned SHA-256"
  check "tampered BYOH package installs nothing" sh -c 'test ! -e "$1/.local" && test ! -e "$1/openkubes"' _ "$h"
  rm -f "$t/v1.2.4/openkubes-byoh-v1.2.4-$platform.tar.gz"
  cp "$OK_TEST_MIRROR/v1.2.4/install-ok.sh" "$t/v1.2.4/"; cp "$OK_TEST_MIRROR/v1.2.4/ok-v1.2.4-$platform.tar.gz" "$t/v1.2.4/"; printf 'x' >> "$t/v1.2.4/ok-v1.2.4-$platform.tar.gz"
  out=$(cd "$h" && HOME=$h OK_RELEASE_BASE="file://$t" timeout 300 sh "$here/ok-cli.sh" --cli-only 2>&1)
  check "cli-only: tampered archive stops" has "$out" "does not match its expected SHA-256"
  cp "$OK_TEST_MIRROR/v1.2.4/ok-v1.2.4-$platform.tar.gz" "$t/v1.2.4/"; printf '\n' >> "$t/v1.2.4/install-ok.sh"
  out=$(cd "$h" && HOME=$h OK_RELEASE_BASE="file://$t" timeout 300 sh "$here/ok-cli.sh" --cli-only 2>&1)
  check "cli-only: tampered install-ok.sh stops" has "$out" "install-ok.sh does not match"
  check "tampering installs nothing" test ! -e "$h/.local"
  rm -rf "$t" "$h"

  # CLI only, then upgrade from v1.2.3 with the full installer.
  h=$(mktemp -d)
  check "cli-only install of v1.2.4" quiet "$h" --cli-only
  check "cli-only installs no workspace" test ! -e "$h/openkubes"
  rm -rf "$h"
  if [ -f "$OK_TEST_MIRROR/v1.2.3/ok-v1.2.3-$platform.tar.gz" ] && [ "$platform" = linux-amd64 ]; then
    h=$(mktemp -d)
    check "cli-only: explicit unpinned v1.2.3 with --sha256" quiet "$h" --cli-only --version v1.2.3 --sha256 e4e8a27a55ccdc3ed18456ef8417f1cc274d74a760c1d6ef891c522e9963d0fc
    mkdir -p "$h/.config/ok/installations/demo"; echo '{"keep":"me"}' > "$h/.config/ok/installations/demo/installation.json"
    before=$(find "$h/.config" -type f -exec cat {} + | cksum)
    check "full install upgrades from v1.2.3" quiet "$h"
    check "upgrade activates v1.2.4" sh -c '[ "$("$1/.local/bin/ok" version | cut -d" " -f1)" = v1.2.4 ]' _ "$h"
    check "upgrade keeps the previous bundle" test -d "$h/.local/share/ok/ok-v1.2.3-$platform"
    check "upgrade leaves installation contexts untouched" sh -c '[ "$(find "$1/.config" -type f -exec cat {} + | cksum)" = "$2" ]' _ "$h" "$before"
    rm -rf "$h"
  fi
fi

echo "installer tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
