# OpenKubes

**One Engine. One CLI. Any Infrastructure.**

OpenKubes brings a consistent Kubernetes lifecycle to cloud, bare metal, virtual
machines, and on-premises environments. Use `ok` and a declarative inventory to
provision, upgrade, and tear down protected clusters on your own hosts (BYOH).

[Operator Trainer](https://trainer.openkubes.org/) ·
[Latest release](https://github.com/openkubes/ok-cluster/releases/latest) ·
[Report an issue](https://github.com/openkubes/ok-cluster/issues)

## Install the CLI

```bash
brew tap openkubes/tap
brew update
brew trust openkubes/tap  # Homebrew 7+
brew install openkubes/tap/ok
ok version
```

The `ok` CLI supports macOS and Linux on arm64 and amd64. The separately signed
BYOH runtime supports macOS arm64 and Linux arm64 and amd64. Workload nodes are
prepared Linux hosts. Direct downloads, `install-ok.sh` and SHA-256 checksums are
attached to each [release](https://github.com/openkubes/ok-cluster/releases/latest).

## Learn and operate

The [OpenKubes Operator Trainer](https://trainer.openkubes.org/) is the entry
point for the BYOH Quickstart, Day-2 operations and the maturity of each
capability. Each release's notes define its qualified scope; anything outside it
is not qualified. Reference: [BYOH installation](docs/byoh-installation.md) ·
[BYOH quickstart](docs/byoh-quickstart.md).

## OpenKubes Platform Console

[![OpenKubes Platform Console: clusters view](docs/images/openkubes-console.png)](https://github.com/openkubes/ok-console)

The [OpenKubes Platform Console](https://github.com/openkubes/ok-console) is the
evidence-backed web interface for fleet observations and cluster access. See its
[releases](https://github.com/openkubes/ok-console/releases/latest) for the
current version and its qualified scope.

## Upgrading monitoring storage

See [Upgrading monitoring storage](docs/observability-storage-upgrade.md).

[OK Fleet (`ok2`)](https://github.com/openkubes/ok-fleet) ·
[Historical README](https://github.com/openkubes/ok-cluster/blob/6b335bcab7badc040aa0c7ee6108be9d1ebe594b/README.md) ·
[Apache License 2.0](LICENSE)
