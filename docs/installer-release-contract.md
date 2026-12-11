# Universal Installer release contract v1 (proof of concept)

Status: **proof of concept**. Nothing here is a published release; the
production trust root compiled into the OK CLI is empty, so every production
build refuses every installer release until a signing key is approved.

Architecture decision: OpenKubes Confluence, *ADR: One OK CLI, Universal
Installer and OKLab engine*. The OK CLI stays the only entry point, OKLab stays
the installation and lifecycle engine, OCI is the signed distribution format,
and native bundles without a local container runtime are the preferred target.

## Release

| Object | Rule |
|---|---|
| Release | OCI image index (`application/vnd.oci.image.index.v1+json`), addressed **only** by `sha256` digest. Tags are never resolved for the release itself. |
| Platform runtime | One OCI image manifest per `linux/amd64`, `linux/arm64`, `darwin/arm64`, `darwin/amd64`. Layers are `application/vnd.oci.image.layer.v1.tar+gzip`. Linux entries may additionally be runnable images for CI and air-gap use; the CLI never runs them. |
| Statement | in-toto Statement v1, `predicateType: https://openkubes.io/installer-release/v1`. Exactly one subject: the index digest. Predicate: `product: openkubes-universal-installer`, `version` (SemVer), `oklab {repository, commit}`, `platforms {"os/arch": manifest digest}`. |
| Signature | DSSE envelope (`application/vnd.in-toto+json` payload, ed25519). Stored as the single layer (`application/vnd.dsse.envelope.v1+json`) of a manifest with `artifactType: application/vnd.openkubes.installer.signature.v1` whose `subject` is the index, published under the tag `sha256-<index hex>.okrel`. |
| Trust root | Compiled into the CLI (`internal/installerrelease/trust_root.json`, format `ok-installer-trust-root/v1`): ed25519 keys with key id (sha256 of the raw key), `notBefore`, `notAfter`, `revoked`, and a signature threshold. |

## What `ok installer pull` checks, in order

1. The reference is `<registry>/<repository>@sha256:<hex>` or `oci-layout:/abs/path@sha256:<hex>`; anything else is refused.
2. The index bytes hash to the pinned digest.
3. The signature manifest names exactly this index as subject; its envelope digest matches.
4. At least `threshold` distinct trust-root keys that are inside their validity window and not revoked signed the statement.
5. The statement names the pinned index, the product, a SemVer version (optionally equal to `--version`), a full OKLab commit and every platform; the index lists the same platforms with the same manifest digests.
6. The platform manifest and every layer match their digests and sizes while being staged.
7. Layers are extracted into a staging directory inside the cache (see below), the tree digest is computed, the tree is made read-only, the install record is written last, and the directory is renamed into place.

Release content is never executed by the CLI during these steps.

## Safe extraction

Accepted: regular files, directories, relative symlinks whose target stays in the tree. Refused: absolute or `..` names, names written twice, entries below a symlink or without a preceding directory entry, hard links, devices, FIFOs, OCI whiteouts, setuid/setgid/sticky bits, files and totals above the limits. Modes become 0555/0444 (executable or not); ownership is the current user.

## Local cache

`$XDG_DATA_HOME/ok/installer/releases` (default `~/.local/share/ok/installer/releases`), mode 0700, owned by the user; a symlinked, foreign or group/other-accessible cache is refused. Layout: `sha256-<index hex>/<os>-<arch>/` plus `.ok-installer-release.json` (reference, digests, version, OKLab commit, statement hash, signer key ids, tree digest). `ok installer verify` recomputes the tree digest; a modified release is refused and never silently replaced.

## Key rotation and pinning

- A CLI release adds the successor key while the predecessor is valid; releases in the overlap carry both signatures (DSSE allows several).
- A later CLI release sets `notAfter` or `revoked` on the predecessor; revoked keys are refused regardless of dates.
- Workspaces record the release digest that created them; lifecycle commands use that digest (as Same-Plane already requires the creating CLI version for destroy).
- Production signing should move to the existing GitHub/Sigstore attestation path or a hardware-held key; the DSSE envelope format stays the same.

## Proof of concept

- `go test ./internal/installerrelease ./cmd/ok -run Installer`: contract, trust, rotation, pinning, unsafe archives, cache tampering, registry bearer flow.
- `.github/workflows/installer-poc.yaml`: per platform, build a runtime tree (python-build-standalone CPython with OKLab's hash-locked PyYAML, GNU Make built from source, OKLab at the accepted commit), sign it with an ephemeral key, install it with a development CLI (`-tags okinstallerdev`, trust root from `OK_INSTALLER_DEV_TRUST_ROOT`), and run `scripts/installer-poc/smoke.sh` where Python, Make, Git, Go and Docker are absent (Linux: `debian:bookworm-slim`, no network; macOS: base-system PATH only). The smoke runs `make help` from the release and an OKLab offline test module.

## Remaining operator-machine dependencies (OKLab `ba0d4af`)

| Dependency | Where | Path to removal |
|---|---|---|
| Docker (Colima on macOS) | local reproduction of BYOH binaries (`byoh_agent.py`, `byoh_bundle.py`, `inplace_bundle.py`) in `artifacts.developmentSource` mode | signed, pre-reproduced BYOH release artifacts (`artifacts.release`), verified by the CLI |
| Git | fetching the BYOH development source | same |
| kind | runs on the management **host** over SSH, not on the operator machine | none needed |
| kubectl, kustomize | downloaded by `make init` | ship in the runtime tree |
| OpenSSH client (`ssh`, `ssh-keygen`, `scp`), `openssl`, `curl`, `tar`, `shasum`/`sha256sum`, `bash` | OKLab helpers | OS prerequisites on macOS; on minimal Linux they must be present or shipped |
| `gpg` | air-gap mirror tooling only | out of scope for standalone install |

## Not in this proof of concept

No `ok init`/`ok up` BYOH routing, no workspace management, no registry publication, no production key, no change to OKLab, IG-13 or IG-14.
