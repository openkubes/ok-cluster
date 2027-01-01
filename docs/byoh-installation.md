# Install OpenKubes on your Ubuntu hosts

For the shortest single- and multicluster setup, see the [BYOH quickstart](byoh-quickstart.md).

Install the approved OK CLI for macOS ARM64, Linux AMD64 or Linux ARM64. Run `install-ok.sh --archive <archive> --sha256 <trusted-sha256> --link` to install and activate it. Use `--upgrade` to activate a verified bundle over an existing managed CLI. The same verified package can be installed and activated again. For CLI rollback, run `--upgrade` with the previous archive and its independently obtained SHA-256. Run `ok version` to confirm which CLI your shell is using.

Prepare an Ubuntu 24.04 management host and two Ubuntu BYOH hosts, one control plane and one worker. The operator needs OpenSSH and jq on PATH, noninteractive root SSH to the prepared hosts and any explicitly configured collector, and access to the private Kubernetes API addresses. Obtain each ED25519 SHA-256 fingerprint independently, for example from a VM console, the bare-metal provisioning console or an approved inventory.

```text
ok init
ok up
ok status
ok down
```

`ok init` selects the exact signed runtime shipped by reference with the CLI. It verifies and reuses a local copy or fetches that digest from the OpenKubes registry. A saved installation always uses its original runtime binding. For a fresh guided two-host installation with a compatible runtime, `ok up` presents one plan to the operator acting in both the management administrator and workload operator roles. Review the pinned hosts, audit destination and operations before entering `ok`. A reboot, recovery or changed scope has its own approval.

A repeat verifies or resumes the selected installation. Use `ok recover` when a lifecycle operation was interrupted and preserve the original receipts. After verified teardown, use `ok init --context <new-name>` to begin a clean installation with the current CLI's runtime. Use `ok context` to list contexts, `ok context use <name>` to select one and `ok context paths` to inspect its saved inputs, runtime, logs and evidence. Earlier installations remain selectable as `default`. The user configuration holds the active context. Each workspace retains its reviewed input snapshot and receipts. New workspaces reuse Python and PyYAML from their authenticated immutable runtime.

Kubernetes API auditing is mandatory. The default installation retains logs on each audited host and requires no collector. To add off-host archiving, use `ok init --audit-collector` with a separate Linux collector or `ok init --audit-local` on a dedicated Linux operator. The latter requires root SSH to localhost. Verify the collector fingerprint independently and retain the archive when retiring a cluster.

## Use an existing inventory

```sh
ok init --context edge --inventory hosts.yaml
ok up
ok status
```

Use the native OKLab `hosts.yaml` sections `hosts`, `workloads` and `listeners`. The wizard asks for the workload name, management identity and any requested collector settings. It takes the host addresses, ED25519 fingerprints and reboot policies from the reviewed file. `--file installation.json` can also supply the wizard inputs. Omit `control_plane` and `worker` from the JSON when passing `--inventory`.

The host catalog can include spares and several workload assignments. OKLab verifies catalog identities before admitting them to Reservation Authority. Only the selected workload's pool is enrolled and provisioned. The inventory may use stable asset IDs and optionally pinned machine IDs for VM or bare-metal hosts. Exporters such as OK-VM or OpenTofu can supply the native file when they have independently authenticated fingerprints.

Use the workload name as its listener ID in inventories with several workloads and external endpoints. The first alias of that listener is the API endpoint. With independently named listeners, the CLI uses an unambiguous control-plane address match, or the sole endpoint for a single-workload inventory. Use `ok cluster add <name>` to install another saved assignment. Review the native management and workload approvals during inventory-based installation. Tear down individual workloads with `ok down --cluster <name>`, then management with `ok down --cluster management`.

## Use a private JSON file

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
  "destroy_without_backup": true
}
```

Noninteractive setup prepares local state. Lifecycle authorization in a regular release still requires the operator's terminal.

For optional archiving, add a top-level `"collector"` field with the value `{"ssh_host": "audit.example.test", "fingerprint": "SHA256:<verified fingerprint>", "path": "/srv/okx-audit"}`. Use the real host and verified fingerprint.

## Storage on a fresh BYOH workload

Starting with v1.2.2, a fresh BYOH workload installs the pinned Rancher Local Path
Provisioner. `ok up` checks the controller and uses a temporary Pod and PVC to
verify that the volume binds, supports reads and writes, and is reclaimed. It
makes `local-path` the default only when the workload has no default StorageClass.
An existing default and the settings of other StorageClasses are preserved.

Use `ok init --no-local-path` or set `"local_path_storage": false` in the input
JSON before initializing a context with another storage provider. This setting
also applies to workloads added through that installation. Choose it upfront
if a provider already uses the `local-path` name or runs its own Rancher controller.
Existing installations retain their original runtime and storage configuration.

Local-path volumes use the disk of the node that runs the workload. They are
non-replicated and do not move to a different node after a node failure. Back up
application data before retiring the workload or reusing its hosts. The guarded
BYOH host reset removes the runtime's local-path data with the Kubernetes state.

## Workload protection

Starting with v1.3.0, a fresh workload runs without the No-Replacement Guard
by default (`"protection": "none"`). To enable the Guard, set `"protection":
"guard"` in the input JSON, or `protection: guard` in the Quickstart
`hosts.yaml`, before `ok init`. The choice is fixed at installation. `ok up`
reports the actual mode.

With `none`, the administrator binding still includes permission to register
the workload's Cluster with the Guard. The workload does not use it, and
Cluster API may replace Machines. Resume an interrupted teardown of such a
workload with `ok down`, which asks for approval again. `ok recover` does not
continue it.

A context initialized with v1.2.x and never installed needs the matching
v1.2.x CLI for its first `ok up`. A v1.3.0 CLI stops at the workload step.
That stop can follow earlier management or host writes, so run `ok status`
and inspect the partial state before any retry. Installed v1.2.x workloads
keep their Guard protection.

## Safety notes

Moved from the root README:

- The signed runtime requires a CLI path other users cannot modify. If it
  rejects a shared Homebrew prefix, use the release's `install-ok.sh` with
  `--archive`, `--sha256`, and `--link`, then put `$HOME/.local/bin` first on `PATH`.
- Allow TCP 6443 to the planned API addresses from the operator, management host,
  and workload hosts. Use Pod and Service ranges that do not overlap each other
  or the host network.
- Keep exported kubeconfig credentials private and write them to a new output path.
- `ok recover` resumes recorded work only. Backup restoration and disaster recovery
  are outside the qualified scope. Before `ok down`, review the data-loss warning.
- `ok preview` is experimental and limited to local authoring.
