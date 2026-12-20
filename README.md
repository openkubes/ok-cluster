# OpenKubes

**One Engine. One CLI. Any Infrastructure.**

OpenKubes brings a consistent Kubernetes lifecycle to cloud, bare metal, virtual
machines, and on-premises environments. Use `ok` and a declarative inventory to
provision, upgrade, and tear down protected clusters on your own hosts (BYOH).

[Latest release](https://github.com/openkubes/ok-cluster/releases/latest) ·
[Documentation](https://openkubes.org/getting-started/) ·
[Report an issue](https://github.com/openkubes/ok-cluster/issues)

## Getting started

```bash
brew tap openkubes/tap
brew update
brew trust openkubes/tap  # Homebrew 7+
brew install openkubes/tap/ok
ok version
```

The `ok` CLI supports macOS and Linux on arm64 and amd64. The separately signed
BYOH runtime supports macOS arm64 and Linux arm64 and amd64. Workload nodes are
prepared Linux hosts.

For direct downloads, see the [v1.2.0 release](https://github.com/openkubes/ok-cluster/releases/tag/v1.2.0),
[SHA-256 checksums](https://github.com/openkubes/ok-cluster/releases/download/v1.2.0/SHA256SUMS),
and [build attestation](https://github.com/openkubes/ok-cluster/attestations/84232700).

## Key capabilities

- **Declarative BYOH lifecycle.** Provision, check, and tear down clusters using
  named contexts and host inventories.
- **Protected in-place upgrades.** Upgrade Kubernetes with No-Replacement Guard,
  TLS identity verification, and per-host and quorum checks. v1.2.0 qualified
  v1.36.6 to v1.36.7 on three control-plane nodes and one worker.
- **Guarded, auditable operations.** Review one bound plan per Production Mode
  lifecycle operation or authorize it explicitly with `--yes`. Temporary
  upgrade grants are revoked after verification and cleanup.
- **Multicluster isolation.** Independent teardown and isolation were demonstrated.
  Fresh unattended multicluster provisioning through the public CLI remains unqualified.

`ok preview` is experimental and limited to local authoring. Protected Cluster
Move, general snapshot restore, rollback, and disaster recovery are outside
v1.2.0 scope. See the [release notes](https://github.com/openkubes/ok-cluster/releases/tag/v1.2.0).

## OpenKubes ecosystem

| Product | CLI | Purpose |
| --- | --- | --- |
| OpenKubes | `ok` | Kubernetes lifecycle management |
| [OK Fleet](https://github.com/openkubes/ok-fleet) | `ok2` | Multicluster visibility and operations |

Both CLIs are available through the [OpenKubes Homebrew tap](https://github.com/openkubes/homebrew-tap).

## Documentation and resources

- [OpenKubes website](https://openkubes.org/)
- [Getting started](https://openkubes.org/getting-started/)
- [Historical README and diagrams](https://github.com/openkubes/ok-cluster/blob/6b335bcab7badc040aa0c7ee6108be9d1ebe594b/README.md)

## License

[Apache License 2.0](LICENSE)
