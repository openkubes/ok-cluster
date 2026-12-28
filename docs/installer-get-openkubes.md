# Installation endpoint: get.openkubes.ai/ok-cli

Status: proposal and test candidate. Not deployed.

## Usage

```sh
curl -fsSL https://get.openkubes.ai/ok-cli | sh
```

This one command installs a complete BYOH environment from the existing v1.2.4 release artifacts, without any change to the released CLI:

- the `ok` CLI, under `~/.local` with the link `~/.local/bin/ok`;
- the signed BYOH runtime, verified by digest;
- a workspace `~/openkubes/byoh-<version>` with the `Makefile` for `make discover` and `make ready`, `quickstart.py`, `prepare_host.py`, `hosts.yaml.tpl`, `upgrade-check.yaml`, `TRAINER.md`, `release.digest` and `SHA256SUMS`.

Options:

```sh
curl -fsSL https://get.openkubes.ai/ok-cli | sh -s -- --version v1.2.4
curl -fsSL https://get.openkubes.ai/ok-cli | sh -s -- --dir ~/openkubes/lab2
curl -fsSL https://get.openkubes.ai/ok-cli | sh -s -- --cli-only
curl -fsSLo ok-cli.sh https://get.openkubes.ai/ok-cli && less ok-cli.sh && sh ok-cli.sh
```

`--dir` creates another workspace from the same verified package. Homebrew stays supported for the CLI: `brew install openkubes/tap/ok`.

## Design

`installer/ok-cli.sh` is a thin bootstrap. It adds no packaging and no installation logic of its own.

1. It detects Linux or macOS on amd64 or arm64. The BYOH package exists for Linux amd64, Linux arm64 and Apple Silicon; on an Intel Mac it offers `--cli-only`.
2. It downloads the signed release package `openkubes-byoh-<version>-<platform>.tar.gz` and checks it against a SHA-256 pinned in the script. The script is served from get.openkubes.ai, a channel independent of the GitHub download. The pinned values equal the release notes and `SHA256SUMS`; the CLI values also equal the Homebrew formula.
3. It unpacks the package as the workspace. An existing workspace of the same version is reused and its files are kept; any other existing path is refused.
4. The package's own `cli/install-ok.sh` (pinned) installs the CLI with `--link`, or `--upgrade` over an existing managed link. It verifies the bundle layout, Git commits and `ok version`, installs without root and never overwrites a bundle.
5. The package's own `./install.sh` verifies every package file against the pinned manifest, confirms the CLI build, and pulls and verifies the signed runtime.
6. Installation contexts and their runtime bindings are never touched. Upgrades keep the previous CLI bundle for a rollback.

Root and sudo are refused. Every error ends the script only, never the calling shell, including when it runs from `curl | sh`, and `main` runs on the last line, so a truncated download executes nothing. `OK_RELEASE_BASE=file:///path` installs from a local or air-gapped mirror; the pinned checksums still apply and plain http is refused. With `--cli-only`, `--sha256` accepts an unpinned release and `--verify-provenance` adds `gh attestation verify`.

## Endpoint

`get.openkubes.ai` is a custom domain of the Cloudflare Worker `openkubes-installer`; its source is `installer/worker.js`.

- `GET /ok-cli`: `installer/ok-cli.sh` from a commit on ok-cluster `main`.
- `GET /ok-console`: `installer/ok-console.sh` from a commit on ok-console `main`, which installs the Console on a local kind cluster with the official Helm chart.
- `GET /`: the same as `/ok-console`. It replaced the earlier Docker-based Community Preview script.
- Every other method or path: 404 `Not found`.

Each script is pinned to a commit on `main` and is served only if it matches the SHA-256 pinned in the Worker; otherwise the Worker returns 502. A change to a script goes live only through a reviewed Worker update.

## Release process

For each release, add the CLI archive, BYOH package and `install-ok.sh` checksums to `pinned()`, set `DEFAULT_VERSION` and run the tests. Then set the Worker's commit and SHA-256 for the changed script to its merge commit on `main` and deploy it after approval. Rollback: redeploy the previous Worker version in Cloudflare.

## Console

Helm remains the Console installation method. `get.openkubes.ai/ok-console` only wraps the chart README's Helm command for a local kind trial, and its script lives in the ok-console repository. For existing clusters, use the Helm command directly.

## Tests

```sh
sh installer/test.sh
OK_TEST_MIRROR=/path/to/mirror sh installer/test.sh
```

Covered (42 cases, run as a normal user against a mirror of the official v1.2.4 and v1.2.3 assets):
- Worker routes against a simulated upstream: `/` unchanged, `/ok-cli` hash-checked, 502 for a changed or missing upstream.
- Piped and direct error handling, and http refusal.
- Default install with workspace contents, CLI version and runtime verification.
- Workspace reuse that keeps the user's `hosts.yaml`, refusal of a foreign directory, and a second workspace with `--dir`.
- Tampered package, archive and installer.
- `--cli-only`.
- An upgrade from a v1.2.3 CLI that keeps the previous bundle and leaves installation contexts untouched.
