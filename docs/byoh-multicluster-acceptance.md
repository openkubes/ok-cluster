# BYOH multi-cluster acceptance through the OK CLI

This document maps the OKLab multi-cluster lifecycle to the OK CLI. Every step runs OKLab's documented
operator target from the verified Universal Installer release
(`installerrelease.PrepareLaunch`). The CLI adds no lifecycle logic or gate of its own, and it removes none of OKLab's. Its only
own confirmation is the optional administrator-binding transfer into the workload `day0.yaml` (F-7).

Common arguments: `--topology byoh --release sha256:<release> --workspace <dir>`, written `…` below. `--verbose` and
`--json` are optional. `R` is the release digest.

## Command reference

| # | Step | OK CLI | OKLab target |
|---|---|---|---|
| 1 | Install the signed release | `ok installer pull <registry>/<repo>@sha256:R` | (installer) |
| 2 | Management workspace | `ok init … --workspace /abs/mgmt` | `make init` |
| 3 | Management installation | `ok up … --workspace /abs/mgmt` | `bootstrap` |
| 4 | Hosts | `ok hosts plan …`, then `ok hosts prepare …` (mgmt) | `hosts-plan`, `hosts-prepare` |
| 5 | Commission | `ok commission …` (mgmt) | `commission` |
| 6 | Workload workspaces | `ok init … --workspace /abs/cluster-a --management /abs/mgmt`, and the same for `cluster-b` | `make init` |
| 7 | Authorization | `ok authorize … --workspace /abs/mgmt --workload /abs/cluster-a` (and `cluster-b`) | `authorize WORKLOAD=` |
| 8 | Two independent workloads with the shared Guard | `ok up … --workspace /abs/cluster-a`, then `cluster-b` | `bootstrap`, `reserve`, `enroll`, `provision`, `register-guard`, `protect` |
| 9 | Kubeconfig | `ok kubeconfig …` (each workload) | `kubeconfig` |
| 10 | Network verification | `ok verify …` (alias `ok network-check`; each workload) | `network-check` |
| 11 | Status | `ok status …` (mgmt and workloads) | `status`, `lifecycle-status` |
| 12 | Recovery after an interruption | `ok recover …`, or repeat `ok up …` (continues from the first open step) | `recover` |
| 13 | Selective destroy | `ok down … --workspace /abs/cluster-a`; then `ok status … --workspace /abs/cluster-b` shows the sibling intact | `destroy`: reset, hard clean, enrollment retirement, release of reservations |
| 14 | Hard cleanup without destroy | `ok reset …` (workload) | `reset`: native reset, hard clean, clean-host verification |
| 15 | Management teardown | `ok down … --workspace /abs/mgmt`, after all workloads are gone | `destroy`: refuses while any workload, enrollment or reservation remains |

**Infrastructure preservation.** OKLab never touches the infrastructure provisioner's state, credentials or hosts beyond
its documented host operations. The CLI has no infrastructure access.

**Not available in this release.** These are OKLab release gates, which the CLI shows as `[STOP]`:

- `ok upgrade`, which maps to `upgrade` (B-1);
- a second `scale-out` (S-1);
- `scale-in`.

## Interactive Run 6 (v1.1.0)

Run the regular CLI at the operator's terminal. The operator reviews each bound plan and types one `ok` to authorize
it. Use fresh workspaces and the same verified release digest throughout.

1. Complete A0 on the newly provisioned infrastructure. Record the inventory, distinct host assignments, pinned SSH
   identities, network checks, expected infrastructure state and the clean host readbacks before the first Kubernetes
   change. Check for Kubernetes, BYOH agents, audit observers, lifecycle files and listeners. Retain the reference for
   the final comparison.
2. Verify the signed candidate and initialize the management workspace. Run management `ok up`, then repeat it and
   require a verified no-op with zero confirmations.
3. Prepare the hosts and commission management. Initialize each workload against the completed management workspace,
   configure its intent and authorize it. Install and verify protection for workload A, then install and verify
   protection for workload B.
4. Repeat `ok up` for A and B. Require verified no-ops, zero confirmations and unchanged workspace identities.
5. Begin the regular `ok down` of A. Interrupt it with Ctrl-C after the engine records that the Cluster delete has
   been submitted. Record the exit status, target UID, claim and checkpoint. Repeat `ok down` from the same workspace
   and release while the original approval is valid. Verify continuation of the original claim. If the interruption
   lands before the delete, follow OKLab's documented coordinated-destroy recovery for that checkpoint.
6. Finish teardown of A and verify B's original Cluster UID, reservations, Guard registration and API readiness.
7. Reinstall A with the same name and workspace. Verify a new Cluster UID and protection.
8. Use regular `ok down` for both workloads, then for management. Verify the final clean state against A0. Check
   that the retired audit observers and segment timers are inactive and the retired host pins are absent from active
   collector trust. Verify the retained audit archives and preserve the original pin and teardown evidence.

## Acceptance evidence

For each step, record:

- the CLI outcome line, exit status, lifecycle run IDs and authorization count;
- the technical log path (`$XDG_STATE_HOME/ok/logs`);
- OKLab's own receipts in the workspaces.

`--json` gives a machine-readable record (`ok-lifecycle/v1` engine events and `ok-cli-event/v1`). Acceptance requires all of the following:

- the release is pinned by digest, and `ok installer verify --json` names the signed OKLab commit pinned by the
  candidate's installer source;
- `BYOH RUNTIME COMPLETE` holds;
- completed operations report `[OK]`. The planned interruption reports an interruption and the continuation reports
  success for the original claim;
- the final Clean-State Acceptance passes.

Qualify HA, protected in-place upgrade and release transition after Run 6.
