# Install OpenKubes on your Ubuntu VMs

For the shortest single- and multicluster setup, see the [BYOH quickstart](byoh-quickstart.md).

Install the approved OK CLI for macOS ARM64, Linux AMD64 or Linux ARM64. Prepare an Ubuntu 24.04 management VM and two Ubuntu BYOH hosts, one control plane and one worker. The operator needs OpenSSH and jq on PATH, noninteractive root SSH to the prepared hosts and the existing audit collector, and access to both private Kubernetes API addresses on TCP 6443. Obtain each server's ED25519 SHA-256 fingerprint independently, for example from its VM console.

```text
ok init
ok up
ok status
ok down
```

`ok init` verifies the version-pinned runtime and saves an owner-only installation configuration. For a fresh guided installation with a compatible runtime, `ok up` presents one plan to the operator acting in both the management administrator and workload operator roles. Review the pinned hosts, audit destination and operations before entering `ok`. If a step needs a reboot, recovery or a changed scope, the CLI presents the separate approval. Operators working in separate roles can use the existing management and workload commands for their own workspaces.

A repeat verifies an existing installation. Use `ok recover` when an operation was interrupted and keep its workspaces and receipts. Recovery needs the original lifecycle result and matching receipts. If OKLab stops at a missing result, preserve the original evidence for reconciliation. `ok down` asks for the workload teardown and then the management teardown. The underlying VMs and retained audit evidence remain available.

For repeatable setup, save the following as a private JSON file and run `ok init --file installation.json`. Replace the addresses, exact Linux hostnames and independently verified fingerprints. Set a host's `reboot` field to true to let OKLab include a required reboot in its host preparation plan. `destroy_without_backup` explicitly selects the existing teardown policy for this fresh installation. Review the data-loss warning in the later teardown plan before giving approval.

```json
{
  "format": "ok-installation/v1",
  "name": "openkubes",
  "management": {
    "ssh_host": "192.0.2.10",
    "api_address": "192.0.2.10",
    "fingerprint": "SHA256:<verified fingerprint>"
  },
  "control_plane": {"hostname": "openkubes-cp", "address": "192.0.2.11", "fingerprint": "SHA256:<verified fingerprint>"},
  "worker": {"hostname": "openkubes-worker", "address": "192.0.2.12", "fingerprint": "SHA256:<verified fingerprint>"},
  "collector": {"ssh_host": "audit.example.test", "fingerprint": "SHA256:<verified fingerprint>", "path": "/srv/okx-audit"},
  "destroy_without_backup": true
}
```

Noninteractive setup prepares local state. Lifecycle authorization in a regular release still requires the operator's terminal.
