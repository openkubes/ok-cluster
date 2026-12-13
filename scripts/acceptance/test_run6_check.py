"""Offline checks of the Run 6 judge (no CLI, no engine): python3 -m unittest scripts/acceptance/test_run6_check.py"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CHECK = Path(__file__).with_name("run6_check.py")


def write_run(state, rid, codes, outcome, operation="up", plan_ids=None, mutate_result=False):
    d = Path(state) / "ok" / "runs" / rid
    d.mkdir(parents=True)
    events, plan_ids = [], list(plan_ids or [])
    for i, code in enumerate(codes, 1):
        e = {"sequence": i, "code": code, "operation": operation, "run_id": rid}
        if code in ("AUTHORIZATION_REQUIRED", "PLAN_AUTHORIZED"):
            e["plan_id"] = plan_ids[0] if plan_ids else "sha256:p"
            if code == "PLAN_AUTHORIZED" and plan_ids:
                plan_ids.pop(0)
        events.append(e)
    result = {"outcome": outcome, "run_id": rid, "next": "Repeat with: ok up" if outcome == "stopped" else ""}
    events.append({"sequence": len(events) + 1, "code": "LIFECYCLE_RESULT", "operation": operation,
                   "details": {"result": result}})
    (d / "events.ndjson").write_text("".join(json.dumps(e) + "\n" for e in events))
    (d / "result.json").write_text(json.dumps(dict(result, outcome="success") if mutate_result else result))


class Run6Judge(unittest.TestCase):
    def judge(self, build, expect, status):
        with tempfile.TemporaryDirectory() as t:
            before = Path(t) / "before"
            subprocess.run([sys.executable, "-I", CHECK, "runs", t, before], check=True)
            build(t)
            out = Path(t) / "j.json"
            p = subprocess.run([sys.executable, "-I", CHECK, "judge", t, before, expect, str(status), out],
                               capture_output=True, text=True)
            return p.returncode, json.loads(out.read_text())

    def test_one_ok_up_passes(self):
        rc, r = self.judge(lambda t: (write_run(t, "r0", ["LIFECYCLE_STARTED"], "success", "workspace-info"),
                                      write_run(t, "r1", ["LIFECYCLE_STARTED", "LIFECYCLE_PLAN",
                                                          "AUTHORIZATION_REQUIRED", "PLAN_AUTHORIZED"], "success")),
                           "success:1", 0)
        self.assertEqual((rc, r["verdict"], r["ok_total"]), (0, "PASS", 1))

    def test_noop_with_an_ok_fails(self):
        rc, r = self.judge(lambda t: write_run(t, "r1", ["AUTHORIZATION_REQUIRED", "PLAN_AUTHORIZED"], "success"),
                           "success:0", 0)
        self.assertEqual((rc, r["verdict"]), (1, "FAIL"))

    def test_result_json_must_mirror_the_terminal_event(self):
        rc, r = self.judge(lambda t: write_run(t, "r1", [], "stopped", mutate_result=True), "stopped:0", 2)
        self.assertEqual(r["verdict"], "FAIL")
        self.assertIn("differs", " ".join(r["problems"]))

    def test_gap_in_the_stream_fails(self):
        def build(t):
            write_run(t, "r1", ["LIFECYCLE_STARTED"], "success")
            f = Path(t) / "ok/runs/r1/events.ndjson"
            lines = f.read_text().splitlines(True)
            f.write_text(lines[1])
        rc, r = self.judge(build, "success:0", 0)
        self.assertEqual(r["verdict"], "FAIL")

    def test_stop_after_interrupt_is_judged_by_outcome_and_exit(self):
        rc, r = self.judge(lambda t: write_run(t, "r1", ["LIFECYCLE_STARTED"], "stopped", "down"), "stopped:0", 2)
        self.assertEqual(r["verdict"], "PASS")
        rc, r = self.judge(lambda t: write_run(t, "r1", ["LIFECYCLE_STARTED"], "stopped", "down"), "stopped:0", 0)
        self.assertEqual(r["verdict"], "FAIL")

    def test_plan_rule_needs_exactly_one_ok_per_plan(self):
        ok = lambda t: write_run(t, "r1", ["AUTHORIZATION_REQUIRED", "PLAN_AUTHORIZED"] * 2, "success",
                                 plan_ids=["sha256:a", "sha256:b"])
        self.assertEqual(self.judge(ok, "success:plan", 0)[1]["verdict"], "PASS")
        twice = lambda t: write_run(t, "r1", ["AUTHORIZATION_REQUIRED", "PLAN_AUTHORIZED", "PLAN_AUTHORIZED"],
                                    "success", plan_ids=["sha256:a", "sha256:a"])
        self.assertEqual(self.judge(twice, "success:plan", 0)[1]["verdict"], "FAIL")

    def test_no_run_fails(self):
        self.assertEqual(self.judge(lambda t: None, "success:0", 0)[1]["verdict"], "FAIL")


if __name__ == "__main__":
    unittest.main()
