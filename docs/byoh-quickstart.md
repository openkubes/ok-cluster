# BYOH quickstart

For the **BYOH v1.2.3 Trainer**, follow the [versioned Quickstart](../examples/byoh-quickstart/README.md) from its private directory. Start with dedicated management, three control planes and one worker. Use `make discover`, `make ready`, the printed `ok init` command with both generated files, then `ok up`. The same guide covers single-control-plane installation.

## Manual wizard for a single control plane

Use this guide on macOS ARM64 or Linux AMD64/ARM64 with OpenSSH and `jq` on `PATH`. Prepare one Ubuntu AMD64 management VM, one control-plane VM and one worker VM. Obtain root SSH access and independently verified ED25519 SHA-256 fingerprints for each host. For a signed installation keep audit archives on a Linux host outside the management and workload VMs. On a separate Linux operator host with systemd and root SSH to localhost, run `ok init --audit-local` to keep the archive at `/srv/okx-audit` on the operator host. Otherwise enter a reachable existing Linux collector in the wizard. In both cases provide the collector's independently verified SSH fingerprint. The same collector can serve multiple workloads.

## Install or upgrade the CLI

Download the release bundle and installer for your platform. Obtain the bundle SHA-256 from the release owner. Run `ok version` after activation to check which executable your shell selects.

```sh
sh ./install-ok.sh --archive "$ARCHIVE" --sha256 "$SHA256" --link
ok version
```

For an existing bundle, use `--upgrade` in place of `--link`. The installer retains the previous bundle and updates a managed link. For a standalone older executable, follow the installer message to preserve that file before retrying. Put the activated bin directory first on `PATH`. The installed CLI verifies the signed runtime; a CLI upgrade keeps the runtime already bound to existing installations.

## Install the first cluster

```sh
ok init
ok up
ok status
```

`ok init` asks for the hosts and audit collector and verifies the runtime. If interrupted, repeat `ok init` to review the saved answers or continue with the confirmed configuration. `ok up` shows the exact scope for approval. Repeat `ok up` to verify the completed installation. Run `ok recover` for an interrupted lifecycle operation.

## Add another cluster

Guided addition requires a runtime that supports it. A CLI-only upgrade keeps existing installations on their bound runtime. Bring two unused hosts with their own verified fingerprints. If you reuse a former management VM, verify that its original containers and volumes are gone. Remove Docker and the distribution's containerd and runc packages if they were installed for that management instance, so BYOH can install its pinned runtime. The existing management and collector are reused. Review each plan for the new hosts, the authority extension, the administrator authorization and the workload installation. Repeating the same add command continues from the saved profile and verifies completed steps.

```sh
ok cluster add second
ok status --cluster second
ok recover --cluster second
```

Run `ok recover --cluster second` only for an interrupted operation. Repeat `ok cluster add second` if the addition itself stopped during preparation or installation.

## Export access and remove one workload

```sh
ok kubeconfig --cluster management --output management.kubeconfig
ok kubeconfig --cluster second --output second.kubeconfig
kubectl --kubeconfig second.kubeconfig get nodes
ok down --cluster second
```

Exports create a new private file. The named teardown requires your approval for the selected cluster and its recorded backup policy. Wait for the teardown success message, then use `ok status --cluster <first-name>` to verify the other workload. Live workload status requires an installed cluster with active BYOH enrollments.

After all workloads are removed, use `ok down --cluster management` to review and authorize management teardown separately.
