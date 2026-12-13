# BYOH multi-cluster acceptance through the OK CLI

This document maps the OKLab multi-cluster lifecycle of the integrated candidate (OKLab `1cbac2f`, tree `12aee24`) to the OK CLI. Every
step runs OKLab's own documented operator target, from the verified Universal Installer release
(`installerrelease.PrepareLaunch`). The CLI adds no lifecycle logic or gate of its own, and it removes none of OKLab's. Its only
own confirmation is the optional administrator-binding transfer into the workload `day0.yaml` (F-7).

Common arguments: `--topology byoh --release sha256:<release> --workspace <dir>`, written `…` below. `--verbose` and
`--json` are optional. `R` is the release digest.

## Sequence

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

## Acceptance evidence

For each step, record:

- the CLI outcome line;
- the technical log path (`$XDG_STATE_HOME/ok/logs`);
- OKLab's own receipts in the workspaces.

`--json` gives a machine-readable record (`ok-lifecycle/v1` engine events and `ok-cli-event/v1`). Acceptance requires all of the following:

- the release is pinned by digest, and `ok installer verify --json` names OKLab `1cbac2f68229ad50cfd61e80eeb9808bb6373f6e`;
- `BYOH RUNTIME COMPLETE` holds;
- each step reaches `[OK]` without any gate being bypassed;
- the final Clean-State Acceptance passes.

After this acceptance, HA and in-place upgrade qualification follow, on the same release identity.
