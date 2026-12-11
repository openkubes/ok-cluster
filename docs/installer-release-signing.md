# Universal Installer release signing and trust root approval

This is the procedure for the first production-signed Universal Installer release. It uses the existing contract
([installer-release-contract.md](installer-release-contract.md)) and the existing tools. No step runs without the
owner's explicit approval. Until that approval, `internal/installerrelease/trust_root.json` stays empty
(`threshold: 0`, `keys: []`), and production CLIs refuse every release.

## Decisions for the owner

| Decision | Proposal |
|---|---|
| Key holders | Two named release signers, each holding one ed25519 key on a separate offline machine (encrypted volume, no network while signing) |
| Threshold | `2`: every release carries both signatures. Rotation adds a third key while two remain valid. |
| Key validity | 12 months (`--validity 8760h`). Rotation starts 2 months before expiry. |
| Registry and repository | `ghcr.io/openkubes/ok-installer` (D-7). Publication only by digest; tags are informational. |
| First version | `v1.1.0` of the installer release, built from the qualified pipeline run named in the approval |

## 1. Generate keys (each signer, offline)

```bash
openssl genpkey -algorithm ed25519 -out release-signer.pem      # private, never leaves the machine
openssl pkey -in release-signer.pem -pubout -out release-signer.pub.pem
```

Each signer hands over only `release-signer.pub.pem`. Private keys are never stored in CI, a repository, a chat or the
evidence store.

## 2. Approve the trust root (separate pull request)

```bash
go run ./scripts/installer-poc/pack trust-root \
  --public-key signer-a.pub.pem --public-key signer-b.pub.pem \
  --threshold 2 --not-before 2027-01-01T00:00:00Z --validity 8760h
```

The output (key IDs = sha256 of the raw public keys) goes into `internal/installerrelease/trust_root.json` in its own
pull request. Before merging, the owner and both signers confirm the key IDs out of band. The production CLI release
built from that commit is the first CLI that trusts any installer release.

## 3. Build and qualify the release content (pipeline)

The release pipeline (`.github/workflows/installer-poc.yaml` today; `ci/gitlab/installer-release.gitlab-ci.yml` when
GitLab runners are available) builds:

- the producer inputs (frozen CAPI bundle and, once D-1 lands, the signed BYOH bundles), accepted by OKLab's verifiers;
- one runtime tree per platform (the macOS tree on a native Mac with `macos-proof.sh`);
- a development-signed release for qualification.

Qualification requires `BYOH RUNTIME COMPLETE`, the Linux proof and the macOS proof on the exact trees. The tree
digests in `ok installer verify --json` are recorded.

## 4. Sign (both signers, offline machine)

The signers receive the qualified runtime trees, transferred as archives with their recorded SHA-256 values. On the
signing machine:

```bash
go run ./scripts/installer-poc/pack --out release-layout \
  --signing-key release-signer-a.pem --signing-key release-signer-b.pem \
  --version v1.1.0 --repository ghcr.io/openkubes/ok-installer \
  --oklab-commit <qualified OKLab commit> \
  --tree linux/amd64=… --tree linux/arm64=… --tree darwin/arm64=…
```

The tree digests in the signed statement must equal the qualified ones. Packing is deterministic, so a mismatch
means the content changed. If the two keys live on different machines, the signers pass the unsigned layout between
them. This tool currently signs in one invocation; per-signer signing of the same statement is the remaining
implementation gap (G-1).

## 5. Verify, then publish (separate approval)

1. Pull the signed layout with the production CLI that holds the approved trust root: `ok installer pull
   oci-layout:/abs/release-layout@sha256:…`, then `verify --json`, then the operator acceptance.
2. Push the layout to the approved repository by digest (D-7; registry tooling and approval pending).
3. Record the release digest, the statement, both key IDs and the qualification evidence together.

## Rotation and revocation

- **Rotation:** add the successor public key to the trust root while the predecessor is valid, and ship a CLI release.
  Releases in the overlap carry signatures from both generations.
- **Revocation:** set `revoked: true` for the key and ship a CLI release. Installed releases signed only by that key
  are refused by `verify`, by cache reuse and by `ok installer run`.

## Open items

| ID | Item |
|---|---|
| G-1 | Per-signer signing of one statement (DSSE allows several signatures). Today one `pack` invocation needs both keys. |
| D-6 | Owner approval of signers, threshold, validity and the trust root pull request |
| D-7 | Owner approval of the registry, repository and publication tooling |
| D-8 | Native macOS runners (until then the macOS tree is built and qualified on an operator Mac) |
