# OpenKubes CLI Experience

Consistent. Minimal. Observable. Protected by Design.

The CLI has one renderer and event model: `internal/cliux`. Commands report lifecycle milestones as events. The renderer
never decides success: a command reports `[OK]` only after the operation itself succeeded.

## Status prefixes

| Prefix | Color | Meaning |
|---|---|---|
| `[OK]` | green | Verified successful completion |
| `[INFO]` | blue | Essential information |
| `[WAIT]` | neutral | Operation in progress (in a terminal: an animated green `ok` spinner) |
| `[WARN]` | yellow | Non-fatal condition requiring attention |
| `[FAIL]` | red | Operation failed; the technical log location follows |
| `[STOP]` | red | A safety or authorization gate prevented continuation; the technical log location follows |

## Output modes

| Mode | Selected by | Behavior |
|---|---|---|
| Default | Terminal | Milestones only. The spinner runs during non-interactive operations (release verification), and a static green `[OK]` follows. |
| Plain | `CI`, `NO_COLOR`, `TERM=dumb` or non-terminal output | Same events, without colors or animation |
| Verbose | `--verbose` | Adds the technical details of each event: release, tree digest, OKLab commit, directories |
| JSON | `--json` | One `ok-cli-event/v1` object per line on stdout, without colors or animation. Engine output goes to stderr. |

`ok-cli-event/v1` has these fields:

- `format`, `time`, `command`, `status`, `message`;
- optionally `step`, `fields` (string map) and `log` (the technical log path on `FAIL`/`STOP`).

OKLab steps write their own plans and typed confirmations to the terminal. These pass through in every mode, so no
spinner is drawn over them. In JSON mode they go to stderr.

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

- `ok init`, `ok up`, `ok status`, `ok recover`, `ok down` and the remaining OKLab operator commands (`ok hosts plan|prepare`, `ok commission`, `ok authorize`, `ok kubeconfig`, `ok verify` (alias `ok network-check`), `ok scale-out`, `ok reset`, `ok upgrade`), each with `--topology byoh`, `--verbose` and `--json`; see [byoh-multicluster-acceptance.md](byoh-multicluster-acceptance.md).
- `status`, `recover` and `down` map to OKLab's `status`/`lifecycle-status`, `recover` and `destroy` targets.

Same-Plane commands keep their current output in this change. They use the shared confirmation, and their move to the
renderer follows separately, so that existing scripts and tests stay compatible.

## Coordination with OKLab (Codex)

The CLI and OKLab need these points agreed:

1. **Confirmation token:** OKLab's typed confirmation becomes `ok`, case-insensitive and complete. OKLab currently asks
   for `Okay`. Resource-specific confirmations stay exact.
2. **Gate marker:** OKLab keeps reporting refused gates as a line starting with `STOP:` (the CLI shows them as
   `[STOP]`).
3. **Optional later step:** OKLab emits `ok-cli-event/v1` lines for its milestones, so that the CLI can show them in
   default mode without the full engine output.
