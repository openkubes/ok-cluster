# OpenKubes

**One Engine. One CLI. Any Infrastructure.**

OpenKubes brings a consistent Kubernetes lifecycle to cloud, bare metal, virtual
machines, and on-premises environments. Use `ok` and a declarative inventory to
provision, upgrade, and tear down protected clusters on your own hosts (BYOH).

[Operator Trainer](https://trainer.openkubes.org/) ·
[Latest release](https://github.com/openkubes/ok-cluster/releases/latest) ·
[Report an issue](https://github.com/openkubes/ok-cluster/issues)

## Install

```bash
curl -fsSL https://get.openkubes.ai/ok-cli | sh
```

This installs the `ok` CLI, the signed BYOH runtime and a ready workspace in
`~/openkubes/byoh-<version>` with the host tools and the `hosts.yaml` template, on
Linux amd64/arm64 or Apple Silicon. Run it as your normal user. Options:
`sh -s -- --version vX.Y.Z`, `--dir PATH` or `--cli-only`. To inspect the script
first, download it with `curl -fsSLo ok-cli.sh https://get.openkubes.ai/ok-cli`.

The CLI alone is also available with Homebrew on macOS and Linux:

```bash
brew tap openkubes/tap
brew update
brew trust openkubes/tap  # Homebrew 7+
brew install openkubes/tap/ok
```

Release archives and SHA-256 checksums are attached to each
[release](https://github.com/openkubes/ok-cluster/releases/latest).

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
