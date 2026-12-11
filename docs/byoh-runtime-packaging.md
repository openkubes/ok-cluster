# BYOH runtime packaging

This document belongs to the Universal Installer ADR (One OK CLI, Universal Installer and OKLab engine). It describes how a
Universal Installer release carries the complete BYOH operator runtime. The goal is that `ok init` and `ok up` install
BYOH with nothing on the operator machine except the OK CLI and the operating-system prerequisites listed below: no
development tools, no local container runtime, no local builds and no downloads outside the release.

The release format is unchanged ([installer-release-contract.md](installer-release-contract.md)). The runtime tree of each
platform is signed through its tree digest, as in the proof of concept. Verification and installation of the release are
not affected by this change.

## Runtime tree

`scripts/installer-poc/build-runtime.sh` builds one tree per platform:

| Path | Content | Accepted by |
|---|---|---|
| `bin/python3`, `python/` | CPython 3.12.8 (python-build-standalone), including `ensurepip` and pip | Pinned SHA-256 per platform |
| `bin/make` | GNU Make 4.4.1, built from the pinned source (static on Linux) | Pinned source SHA-256 |
| `oklab/` | OKLab at the pinned commit (`git archive`), plus `.oklab-commit` | Commit pin |
| `artifacts/tools/` | Operator tool archives of this platform, byte-identical to what OKLab `make init` downloads | OKLab `workspace_tools.stage_tool`, with the archive and binary digests from `scripts/mgmt/tools.env` |
| `artifacts/python/wheels/` | Wheels of OKLab `lib/requirements.lock` (PyYAML) | pip `--require-hashes` against the lock |
| `artifacts/byoh/<lock stem>/` | Frozen BYOH bundles, when supplied | OKLab `lib/<bundle>.py verify LOCK DIR` (offline), lock digest from `tools.env` |
| `libexec/operator_artifacts.py` | Producer collection and offline re-check | Part of the signed tree |
| `ok-runtime.json` | `ok-installer-runtime/v1`: components, pins, missing upstream components, `complete` | Part of the signed tree |

The packaging reuses OKLab's existing artifact supply chain. The pins and verifiers belong to OKLab
(`scripts/mgmt/tools.env`, `lib/requirements.lock`, the bundle locks and their offline `verify`). `operator_artifacts.py`
loads OKLab's own functions from the runtime's OKLab tree. It adds no trust decision of its own.

### Offline re-check

`python3 libexec/operator_artifacts.py check RELEASE_DIR [--require-complete]` runs on the operator machine, without
network or development tools:

1. Each tool archive is passed through OKLab's unchanged `stage_tool`, with a fetch that reads from the release.
2. OKLab's unchanged `stage_venv` and `verify_venv` build and check the `.venv`. pip is limited to the packaged wheels
   (`PIP_NO_INDEX`, `PIP_FIND_LINKS`; `make init` passes `PIP_*` through).
3. Every packaged bundle is checked with its offline `verify`.
4. Missing upstream components are listed. With `--require-complete`, the check stops while any are missing.

The Linux CI proof (`.github/workflows/installer-poc.yaml`) and the macOS proof (`scripts/installer-poc/macos-proof.sh`)
run this check inside the clean, network-less installation step through `smoke.sh`. A modified tool archive is refused by
OKLab's own digest check.

## Operator tool inventory (OKLab `ba0d4af`)

| Tool | Used on the operator machine by | Disposition |
|---|---|---|
| CPython 3.12–3.14 | Make, Day-0, every `lib/` engine | **Packaged** |
| PyYAML | Day-0 (`.venv`) | **Packaged** wheel; OKLab `.venv` built offline |
| GNU Make | Make entry points | **Packaged** |
| kubectl, kustomize | Installed by `make init`; Day-0, host reuse, upgrade | **Packaged** archives (tools.env pins). `make init` still downloads them (D-2). |
| clusterctl | Runs on the management host from the CAPI bundle | In the frozen CAPI bundle (D-3) |
| ssh, scp, ssh-keygen, ssh-keyscan | `remote.sh`, Day-0, BYOH enrollment | **OS prerequisite** (OpenSSH client) |
| openssl | BYOH enrollment (CSR checks) | **OS prerequisite** (macOS: system LibreSSL) |
| sh, bash, tar | Make recipes, `remote.sh` | **OS prerequisite** |
| shasum | `remote.sh`, host reuse, upgrade | **OS prerequisite** on macOS; on minimal Linux it is missing (part of Perl), so see D-9 |
| git | `remote.sh` source integrity, Day-0 retirement pin check, development source cache, bundle builders | **Not packaged**: release mode must work without it (D-5) |
| docker | Bundle builders (`byoh_bundle`, `byoh_agent`, `inplace_bundle`), airgap tooling | **Not needed on the operator machine** once bundles come from the release (D-1, D-3, D-4). Docker on the management host is pinned separately (`MGMT_*`). |
| cosign | `capi_bundle build` | Producer only |
| curl, gpg | airgap APT tooling, benchmarks | Producer or host only |
| kind, flock | `kind-up.sh` on the management host | Host only (tools.env pins) |
| jq, GNU `timeout` | Day-2 scripts: host reuse, upgrade, retire enrollments | Not in the Day-0 path. Not in the macOS base system (`timeout`), not pinned by OKLab (D-9). |
| ok-baremetal-byoh `hack/inplace` | `upgrade.sh` (checkout) | Day-2; needs release-packaged tooling (D-10) |
| tofu, wg | `bin/lab` (Scaleway lab infrastructure) | Outside the BYOH product scope |

## Dependency register

These items keep `ok-runtime.json` at `complete: false` or block a fully offline `ok up`. Each one is listed in the
runtime manifest, and the owner closes it upstream. Security checks are not relaxed to compensate.

| ID | Owner | Missing upstream artifact or change | Effect until closed |
|---|---|---|---|
| D-1 | ok-baremetal-byoh (Codex) | Signed BYOH release of controller, host agent and guard/extension images (PR #48, `docs/release.md`; open, unmerged, no signatures yet). Alternative: frozen `byoh_bundle` / `byoh_agent` from the release producer | `BYOH_LOCK` and `BYOH_AGENT_LOCK` bundles are absent; Day-0 builds them with Docker and the BYOH source |
| D-2 | OKLab (Codex) | `make init` takes the tool archives from the installer release (`stage_tool` with a release fetch; same pins, same checks) | `make init` downloads kubectl/kustomize from dl.k8s.io / GitHub |
| D-3 | Release producer | Frozen CAPI bundle (`capi_bundle build`: network, cosign) produced in the release pipeline | `CAPI_LOCK` bundle absent |
| D-4 | OKLab (Codex) | In-place guard/extension bundles are built per lab (`inplace_bundle build GUARD EXT LAB REGISTRY OUT`); they need a lab-independent release form, or must be built from signed images without Docker | In-place components need Docker and the BYOH source |
| D-5 | OKLab (Codex) | Artifact Release Mode: `artifacts.release` in `day0.yaml` (currently stops and points to D-1), bundle staging into `mgmt/artifacts/<lock stem>` from the release, and source integrity without Git (`remote.sh` lines 191 and 255–272, Day-0 retirement pin check `git show HEAD:`). The signed release tree digest replaces the Git checks. | OKLab requires a Git checkout of itself |
| D-6 | ok-cluster / owner | Production trust root and production signing in the release pipeline (KMS or HSM key, rotation procedure) | Releases can only be development-signed |
| D-7 | Owner | Approval of the release registry and publication | No push |
| D-8 | Infrastructure | Native macOS runners for darwin/arm64 (and darwin/amd64) trees in the pipeline | macOS trees are built and qualified locally with `macos-proof.sh`; macOS Intel is not qualified |
| D-9 | OKLab (Codex) | Pins for `jq` and a portable `timeout`, or Python replacements in the Day-2 scripts; `shasum` fallback to `sha256sum` on Linux | Day-2 lifecycle needs these tools on the operator machine |
| D-10 | ok-baremetal-byoh / OKLab | `hack/inplace` upgrade tooling as a release artifact instead of a checkout | Upgrades need the BYOH source |

## Coordination with Codex (OKLab Artifact Release Mode, IG-13, IG-14)

- This branch changes no OKLab file. The runtime pins OKLab `main` @ `ba0d4af`. IG-13 (`make hosts-plan` /
  `make hosts-prepare`, ok-lab PR #17) and IG-14 (management teardown) are picked up by moving `OKLAB_COMMIT` once they
  are merged. They do not change the packaging interface.
- The interface that OKLab release mode can rely on:
  - Release directory `$OK_INSTALLER_RELEASE` (the verified, read-only cache directory).
  - Tool archives at `artifacts/tools/<archive file name of the tools.env URL>`.
  - Wheels at `artifacts/python/wheels/`.
  - Bundles at `artifacts/byoh/<lock stem>/`, in the same layout as `mgmt/artifacts/<lock stem>`.
  - The component list in `ok-runtime.json`.
- OKLab keeps every pin and verifier. Release mode only changes where bytes come from (D-2, D-5). The offline check here
  already shows that OKLab's existing `stage_tool`, `stage_venv`/`verify_venv` and bundle `verify` accept the packaged
  artifacts unchanged.

## GitLab release pipeline

`ci/gitlab/installer-release.gitlab-ci.yml` is prepared and not activated. A project's `.gitlab-ci.yml` includes it.

1. `runtime:linux-*`: native runners build each tree with `build-platform.sh`.
2. `release:development`: builds a development release signed with an ephemeral key.
3. `verify:linux-amd64`: installs and re-verifies it with the development CLI and runs `smoke.sh`, which includes the
   offline re-check.
4. `release:sign` and `release:publish`: manual jobs for protected `v*` tags only. They stop while the production trust
   root is empty (D-6) and publication is not authorized (D-7).

Builder and verification images must be pinned by digest; the jobs refuse anything else.
