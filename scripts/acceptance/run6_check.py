#!/usr/bin/env python3
"""Run 6 evidence checks (read-only). Used by run6.sh; never answers or writes an authorization.

  snapshot <workspace> <out>              file digests of a workspace (no-op proof)
  runs <state> <out>                      list of lifecycle run IDs
  judge <state> <before-runs> <expect> <exit> <out.json>
                                          judge the runs one command created against its target
  cluster-uid <workspace>                 clusterUID of the workload's topology state ("-" if none)

<expect> is "<outcome>:<oks>": outcome success|stopped|interrupted, oks a number or "plan"
(exactly one ok per bound plan, as many plans as the engine showed).
"""
import hashlib
import json
import os
import sys
from pathlib import Path

SKIP = {".venv", "bin", "logs"}


def snapshot(workspace, out):
    rows = []
    root = Path(workspace)
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP)
        for name in sorted(files):
            path = Path(base) / name
            if name.endswith(".log") or path.is_symlink():
                continue
            rows.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(root)}")
    Path(out).write_text("\n".join(rows) + "\n")


def runs(state, out):
    d = Path(state) / "ok" / "runs"
    Path(out).write_text("".join(f"{r}\n" for r in sorted(os.listdir(d))) if d.is_dir() else "")


def check_run(path):
    """One run: gapless stream, one terminal result last, result.json identical. Returns facts or raises."""
    lines = (path / "events.ndjson").read_bytes()
    if not lines.endswith(b"\n"):
        raise ValueError("event stream is not terminated")
    events = [json.loads(line) for line in lines.splitlines()]
    if [e["sequence"] for e in events] != list(range(1, len(events) + 1)):
        raise ValueError("event stream has gaps")
    codes = [e["code"] for e in events]
    if codes.count("LIFECYCLE_RESULT") != 1 or codes[-1] != "LIFECYCLE_RESULT":
        raise ValueError("no single terminal result")
    result = events[-1].get("details", {}).get("result")
    if json.loads((path / "result.json").read_bytes()) != result:
        raise ValueError("result.json differs from the terminal event")
    required = [e.get("plan_id") or e.get("details", {}).get("plan_id") for e in events
                if e["code"] == "AUTHORIZATION_REQUIRED"]
    authorized = [e.get("plan_id") or e.get("details", {}).get("plan_id") for e in events
                  if e["code"] == "PLAN_AUTHORIZED"]
    return {"run": path.name, "operation": events[0].get("operation"), "events": len(events),
            "outcome": result.get("outcome"), "plans": codes.count("LIFECYCLE_PLAN"),
            "auth_required": len(required), "authorized": len(authorized),
            "declined": codes.count("AUTHORIZATION_DECLINED"),
            "one_ok_per_plan": len(authorized) == len(set(authorized)) and len(authorized) <= len(required),
            "reason": result.get("reason", ""), "next": result.get("next", "")}


def judge(state, before, expect, exit_status, out):
    known = set(Path(before).read_text().split())
    d = Path(state) / "ok" / "runs"
    new = sorted(r for r in os.listdir(d) if r not in known) if d.is_dir() else []
    outcome, oks = expect.split(":")
    facts, problems = [], []
    for r in new:
        try:
            facts.append(check_run(d / r))
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
            problems.append(f"run {r}: {error}")
    work = [f for f in facts if f["operation"] != "workspace-info"]
    total = sum(f["authorized"] for f in work)
    last = work[-1]["outcome"] if work else None
    if not work:
        problems.append("the command created no lifecycle run")
    if last != outcome:
        problems.append(f"outcome {last}, expected {outcome}")
    if any(f["declined"] for f in work):
        problems.append("an authorization was declined")
    if not all(f["one_ok_per_plan"] for f in work):
        problems.append("a plan was authorized more than once")
    if oks == "plan":
        if any(f["authorized"] != f["auth_required"] for f in work if f["outcome"] == "success"):
            problems.append("a bound plan was not authorized exactly once")
    elif total != int(oks):
        problems.append(f"{total} ok, expected {oks}")
    expected_exit = 0 if outcome == "success" else None
    if expected_exit is not None and int(exit_status) != expected_exit:
        problems.append(f"exit status {exit_status}, expected 0")
    if expected_exit is None and int(exit_status) == 0:
        problems.append(f"exit status 0 for an expected {outcome}")
    report = {"expect": expect, "exit_status": int(exit_status), "ok_total": total, "runs": facts,
              "verdict": "PASS" if not problems else "FAIL", "problems": problems}
    Path(out).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    for f in facts:
        print(f"   run {f['run']} {f['operation']}: outcome={f['outcome']} plans={f['plans']} "
              f"ok={f['authorized']}/{f['auth_required']} events={f['events']}")
    print(f"   {report['verdict']}: {total} ok, expected {expect}" + "".join(f"\n   - {p}" for p in problems))
    return 0 if not problems else 1


def cluster_uid(workspace):
    for path in sorted(Path(workspace).glob("*/host-reuse/topology-state.json")):
        print(json.loads(path.read_text()).get("clusterUID") or "-")
        return
    print("-")


if __name__ == "__main__":
    command, args = sys.argv[1], sys.argv[2:]
    if command == "snapshot":
        snapshot(*args)
    elif command == "runs":
        runs(*args)
    elif command == "judge":
        sys.exit(judge(*args))
    elif command == "cluster-uid":
        cluster_uid(*args)
    else:
        sys.exit(__doc__)
