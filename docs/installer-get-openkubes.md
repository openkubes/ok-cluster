# CLI installation endpoint: get.openkubes.ai/ok-cli

Status: proposal and test candidate. Not deployed.

## Usage

```sh
curl -fsSL https://get.openkubes.ai/ok-cli | sh
curl -fsSL https://get.openkubes.ai/ok-cli | sh -s -- --version v1.2.4
```

Inspect before running:

```sh
curl -fsSLo ok-cli.sh https://get.openkubes.ai/ok-cli
less ok-cli.sh
sh ok-cli.sh
```

Homebrew stays supported: `brew install openkubes/tap/ok`.

## Design

`installer/ok-cli.sh` is a thin bootstrap around the release's own `install-ok.sh`. It is not a second installation engine.

1. Detects Linux or macOS on amd64 or arm64. Anything else stops with a clear message.
2. Downloads `install-ok.sh` and `ok-<version>-<os>-<arch>.tar.gz` from the official GitHub release.
3. Checks both against SHA-256 values pinned in the script. The script is served from get.openkubes.ai, a channel independent of the release download, just as the Homebrew tap pins the same values. For v1.2.4 the pinned values equal the release `SHA256SUMS`, the Homebrew formula and the value embedded in the qualified BYOH package.
4. Runs `install-ok.sh --archive … --sha256 … --link`, or `--upgrade` when `~/.local/bin/ok` already links to a managed bundle. `install-ok.sh` verifies the bundle again (layout, Git commits, `ok version`), installs under `~/.local/share/ok` without root, never overwrites a bundle and never edits shell startup files.
5. Installation contexts are never touched; they keep their saved runtime bindings. The signed runtime is still verified by digest by `ok init` and `ok installer verify`.

Behaviour:

- `--version` or `OK_VERSION` selects a release. A release that is not pinned needs `--sha256` with a checksum from an independent channel.
- `--verify-provenance` additionally runs `gh attestation verify` on the archive.
- Root and sudo are refused.
- Every error ends the script only, never the calling shell, including when it runs from `curl | sh`. `main` runs on the last line, so a truncated download executes nothing.
- `OK_RELEASE_BASE=file:///path` installs from a local or air-gapped mirror. The pinned checksums still apply, and plain http is refused.

## Endpoint

`get.openkubes.ai` is already a custom domain of the Cloudflare Worker `openkubes-installer`. No new domain, Worker or DNS record is needed.

Live behaviour on 27 December 2026: `GET /` serves the Console Community Preview script (sha256 `f75895f9…`); every other method or path returns 404 `Not found`.

`installer/build-worker.mjs` builds `installer/dist/worker.js` with:

- `GET /`: unchanged, byte for byte (`installer/root-console-preview.sh`, same headers).
- `GET /ok-cli`: `installer/ok-cli.sh`, `text/x-shellscript`, `max-age=300`, `nosniff`.
- Everything else: unchanged 404.

The Worker's current source is not in a repository. Before deploying, compare it with this candidate in the Cloudflare dashboard. If it does more than the behaviour observed above, add only the `/ok-cli` route to the existing source instead.

## Release process

For each CLI release, add the four archive checksums (and `install-ok.sh` if it changed) to `pinned()`, set `DEFAULT_VERSION`, run the tests, rebuild the Worker and deploy it after approval. Rollback: redeploy the previous Worker version in Cloudflare.

## Console

Helm remains the preferred Console installation method. This candidate adds no Console workflow. It keeps the existing `/` Community Preview script unchanged, which is pinned to `community-preview-2026-10-24` and Docker-based. Retiring it is a separate founder decision.

## Tests

```sh
sh installer/test.sh
OK_TEST_MIRROR=/path/to/mirror sh installer/test.sh
```

Covered: Worker routes, piped and direct error handling, http refusal, a fresh install from a mirror of the official v1.2.4 assets, idempotent repeat, tampered archive and installer, an explicit v1.2.3 with `--sha256`, and an upgrade from v1.2.3 to v1.2.4 that keeps the previous bundle and leaves installation contexts untouched. Run as a normal user.
