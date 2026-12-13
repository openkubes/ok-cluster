# OpenKubes CLI Experience

Consistent. Minimal. Observable. Protected by Design.

The CLI has one renderer and event model: `internal/cliux`. Commands report lifecycle milestones as events. The renderer
never decides success: a command reports `[OK]` only after the operation itself succeeded.

## Status prefixes

| Prefix | Color | Meaning |
|---|---|---|
| `[DEBUG]` | dim | Diagnostics (`--debug` only) |
| `[OK]` | green | Verified successful completion |
| `[INFO]` | blue | Essential information |
| `[WAIT]` | neutral | Operation in progress (in a terminal: an animated green `ok` spinner) |
| `[WARN]` | yellow | Non-fatal condition requiring attention |
| `[ERROR]` | red | An error the engine reports |
| `[FAIL]` | red | Operation failed; the technical log location follows |
| `[STOP]` | red | A safety or authorization gate prevented continuation; the technical log location follows |

## Output modes

| Mode | Selected by | Behavior |
|---|---|---|
| Default | Terminal | Milestones (`OK`, `WAIT`, `WARN`, `ERROR`, `FAIL`, `STOP`) with target and elapsed time, the bound plan and the authorization result. During work an animated green `ok` spinner runs. No percentages are invented. |
| Plain | `CI`, `NO_COLOR`, `TERM=dumb` or non-terminal output | Same events, without colors or animation |
| Verbose | `--verbose` | Adds `INFO` events and technical details: release, tree digest, OKLab commit, run IDs, directories |
| Debug | `--debug` | Adds `DEBUG` events and, on failure, an excerpt of the technical log |
| JSON | `--json` | NDJSON only on stdout: the engine's `ok-lifecycle/v1` events unchanged, plus the CLI's own `ok-cli-event/v1` milestones. No spinner, no colors, no engine output. |

`ok-cli-event/v1` has these fields:

- `format`, `time`, `command`, `status`, `message`;
- optionally `step`, `fields` (string map) and `log` (the technical log path on `FAIL`/`STOP`).

## ok-lifecycle/v1 (structured engine events)

A release whose engine implements the frozen `ok-lifecycle/v1` contract (it ships `oklab/lib/lifecycle_events.py`) is
observed only through its event stream (`internal/lifecycle`):

- Per Make target the CLI creates a private run directory `$XDG_STATE_HOME/ok/runs/<run_id>/` (mode `0700`, canonical,
  never reused). It passes `OKC_RUN_ID` and `OKC_RUN_DIR`. A command that runs several targets (`ok up`) groups their run
  IDs.
- The engine's stdout and stderr go to the technical log only. The CLI renders the events.
- `LIFECYCLE_PLAN`: the complete bound plan is shown (operation, role, release, scope, changes, warnings, protections,
  prerequisites, expiry).
- `AUTHORIZATION_REQUIRED`: the CLI reads one line from the controlling terminal (`/dev/tty`) and relays exactly that
  line to the engine. The engine alone accepts exact `ok`. Without a terminal, stdin is closed and the engine declines.
  The CLI never generates `ok`, has no `--yes`, and never carries an authorization from one plan to another.
- Success requires all of the following: a gapless, valid stream ending in `LIFECYCLE_RESULT` with outcome `success`;
  an identical `result.json`; and process exit status 0. A missing stream, a missing result, a gap or any
  inconsistency is `[FAIL]`. `stopped` and `interrupted` are `[STOP]`. Every failure shows the run directory and the
  evidence path.

- The engine runs under GNU make, which ends with its own status 2 when the engine fails. That one difference is
  accepted only when the stream is valid and gapless, the terminal result records a non-success outcome with a non-zero
  status, and `result.json` is identical. Then the operator sees the engine's real reason instead of a status
  mismatch. Every other difference, and any missing or invalid evidence, stays `[FAIL]`. Success always needs recorded
  0 and process 0.
- Ctrl-C reaches the engine directly. If the engine ends while its authorization question is open, the CLI reports
  that at once and relays nothing. In the `ok init` wizard, Ctrl-C ends the wizard and creates nothing.
- The spinner and the milestones describe the operation (for example "Management cluster installation"). The Make target
  is shown in the `--verbose` fields and in the technical log.
- A repeated `ok up` over completed steps is a verified no-op: no question, no authorization, one run per step and
  `[OK]` (live-qualified in Run 5, R4/L3b).

**Unified workload up.** For a release that provides it (OKLab `873976a`, `lib/workload_up.py`), `ok up` in a
workload workspace runs one `make up`. The engine lists only the pending steps in one bound plan, asks for one `ok`,
reports `[i/n]` progress per step, and verifies completed steps without asking. `--from <step>` keeps the individual
targets for explicit recovery. The management path and older releases keep the step sequence.

**Operator experience (CR-1).** The engine fields below are optional and additive; without them, behaviour stays as it is.
- The plan is shown grouped: summary, what will change, warnings, what stays protected, what is required, role, and
  validity. Digests appear with `--verbose`.
- Events of the authorized sub-steps (`step` equal to a `plan.changes` entry) show as `[i/n] <message>`.
- A STOP or FAIL shows the engine's `reason` and `next` next to the run and evidence paths.
- `ok kubeconfig` prints `Kubeconfig: <path>` and `export KUBECONFIG=<path>` when the engine reports the path. It never
  prints the file content.
- If the engine reports the administrator binding as `transferred` inside its authorized plan, the CLI only reads it
  back and asks no second question.
- `ok logs [--follow] [--lines N]` shows the newest private technical log, read-only. `--follow` keeps printing until
  Ctrl-C.

Older verified releases keep their legacy behavior: OKLab writes plans and confirmations to the terminal, and the CLI
reports milestones around them. In JSON mode that output goes to stderr.

## Technical logs

Every run writes a complete technical log, private to the user: `$XDG_STATE_HOME/ok/logs` (default
`~/.local/state/ok/logs`), directory mode `0700`, files `0600`. It holds the CLI's notes (release identity, launched
command, outcome) and the engine's complete output. The CLI prints only the log's location, and only on failure or stop.
It never prints environment values or credentials.

Existing receipts and evidence reports of OKLab and the CLI are unchanged.

## Outcomes and exit codes

- `[FAIL]`: the operation exited non-zero.
- `[STOP]`: a gate refused, which means either OKLab's `STOP:` line or a CLI refusal before anything started.
  Interrupted operations (Ctrl-C, SIGTERM) are also `[STOP] … was interrupted; nothing further was started`.
- No outcome is reported twice. Exit codes stay as before (`2` for errors).
- `ok up` prints the `--from <step>` continuation. OKLab's own recovery (`ok recover`, that is, `make recover`) is
  unchanged.

## Confirmations

- The generic confirmation token is `ok`, case-insensitive (`ok`, `OK`, `Ok`). Only the complete token is accepted:
  `okay`, `o`, `ok!` and `ok ok` are refused. Surrounding spaces are ignored.
- Resource-specific and stronger tokens (for example `provision <cluster>`) stay exact and case-sensitive.
- Existing scopes, plan bindings, approvals, destructive-operation safeguards and Guard guarantees are unchanged.
  Destroy still requires an interactive terminal, and `no` or an empty answer cancels.

The Go CLI already used `ok` for its generic confirmations; this change makes the token case-insensitive through one
shared function (`cliux.Confirm`).

## Commands

The BYOH lifecycle commands use the renderer:

- `ok init`, `ok up`, `ok status`, `ok verify` and `ok down`, plus the remaining OKLab operator commands:
  - `ok hosts plan|prepare`, `ok commission`, `ok authorize`, `ok kubeconfig`;
  - `ok network-check` (the same as `ok verify`), `ok scale-out`, `ok reset`, `ok upgrade`, `ok recover`.
  See [byoh-multicluster-acceptance.md](byoh-multicluster-acceptance.md).
- **Workspace and release resolution (F-6).** The workspace defaults to the current directory.
  - The release comes from the workspace's `Makefile` symlink into the installed release.
  - With a v1 release, the read-only `make workspace-info` then confirms kind, topology, target and runtime digest.
  - An explicit `--release` or `--topology` that differs stops before any lifecycle target. `--topology byoh` and
    `--release` remain accepted.
  - `ok <command> --workspace /abs/<ws>` and the same command run inside the workspace are equivalent: routing, flags
    and help (`ok up --help`, `ok help up`) are the same. Only a workspace bound to an installed release routes to BYOH;
    everything else keeps the Same-Plane/Runner path.
- **Repeated lifecycle.** The CLI keeps no client-side lifecycle state. `ok up`, a repeated `ok up` (verified no-op),
  `ok down` and a new `ok up` for the next cluster generation are each decided by the engine. Every bound plan takes
  one personal `ok`.
- **`ok init` wizard.** In a terminal, `ok init` without arguments asks only what the workspace needs: kind,
  management workspace for a workload, directory and release. It offers validated defaults, refuses non-empty
  directories, shows a summary and asks for `ok`.
  - The non-interactive path is `ok init --release … --workspace … [--management …]`.
  - Neither path changes infrastructure, and neither authorizes anything.
- **Administrator binding (F-7).** After a successful `ok authorize --workload <ws>`, the CLI shows the sealed binding
  digest. After a separate `ok` at the terminal, it writes `administrator.sha256` into the workload's `day0.yaml`; no
  other line changes. Without confirmation, it prints the manual step. The workload operator still runs `ok up`
  under their own role.
- **Protected Release Transition.** `ok release-transition --from sha256:<original> --to sha256:<target>` moves a workspace to another signed
  release. No component is reinstalled.
  - The CLI first verifies both releases (installer signature and tree; the target must be complete and implement
    `ok-lifecycle/v1`).
  - It records the workspace identity under the source release (`workspace-info`). It then runs the target release's
    `transition-release` with `ORIGINAL_RELEASE=<original>` in the workspace. The original digest stays the input for
    every repeat and resume, even after the binding has switched.
  - The engine shows its bound plan and accepts one exact `ok`; the CLI relays the operator's own line.
  - Success also requires two checks: the workspace binding must then name the target, and the target's
    `workspace-info` must report the same kind, target and management UID. Anything else is `[FAIL]` or `[STOP]`.
  - A repeated transition (workspace already bound to the target) runs the same engine path with the original digest.
    The engine verifies the no-op: no plan and no question.
- **Workload reprovisioning (F-11).** After a completed coordinated destroy, the next generation of the same workload
  comes from `ok up --workspace <ws> --release sha256:<successor> --reprovision-from <previous workload>`.
  - `<previous workload>` locates the completed destroy: another workspace, or the same workspace for later
    generations. The engine verifies that evidence; it is never authority.
  - The CLI verifies the bound release and the successor (complete, `ok-lifecycle/v1`, unified workload up). It then
    runs `reprovision-up ORIGINAL_RELEASE=<bound> REPROVISION_FROM=<previous>` of the successor, or
    `up REPROVISION_FROM=<previous>` when the successor is the bound release.
  - The engine shows one bound plan, including the retirement of the sealed previous generation, and accepts one
    `ok`. The same command repeated is a verified no-op.
  - No binding moves: afterwards the CLI checks the workspace binding and identity. Without `--reprovision-from`, an
    explicit `--release` that differs from the binding still stops.
- **Status mapping.** `status`, `recover` and `down` map to OKLab's `status`/`lifecycle-status`, `recover` and
  `destroy` targets.
- **`ok version`.** It prints version and revision, plus the build artifact (`-X main.artifact=…`). If the effective
  installer trust root expires within 45 days (acceptance builds), it also prints that expiry: a warning 7 days
  before expiry, and `STOP` after it. The released CLI must be restored before then (F-9).

Same-Plane commands keep their current output in this change. They use the shared confirmation, and their move to the
renderer follows separately, so that existing scripts and tests stay compatible.

## Coordination with OKLab (Codex)

The interface is the frozen `ok-lifecycle/v1` contract: run directory, event envelope, plan, authorization and result
projections, `workspace-info`, and the authorization handshake. The engine owns planning, authorization and every
lifecycle action. The CLI owns presentation, input relay and the success decision described above. For v1 engine
authorizations, the engine accepts only exact lowercase `ok`. The CLI's own `cliux.Confirm` rule applies to CLI-side
confirmations only.
