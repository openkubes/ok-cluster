"""Exercise the CI classifier with real Git trees and both event payloads."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / ".github/scripts/ci-change-scope.py"


class ChangeScopeTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.repo = Path(scratch.name)
        self.git("init", "--initial-branch=main")
        self.git("config", "user.name", "CI fixture")
        self.git("config", "user.email", "ci@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        self.write("README.md", "# Original\n")
        self.write("main.go", "package original\n")
        self.base = self.commit()

    def git(self, *args):
        return subprocess.check_output(
            ["git", *args], cwd=self.repo, text=True, stderr=subprocess.PIPE, timeout=10
        ).strip()

    def write(self, name, content):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-m", "fixture")
        return self.git("rev-parse", "HEAD")

    def run_classifier(self, event_name, event, expected, exit_code=0):
        with tempfile.TemporaryDirectory() as scratch:
            event_file = Path(scratch) / "event.json"
            output = Path(scratch) / "output"
            event_file.write_text(json.dumps(event), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-B", str(SCRIPT)],
                cwd=self.repo,
                env={
                    **os.environ,
                    "GITHUB_EVENT_NAME": event_name,
                    "GITHUB_EVENT_PATH": str(event_file),
                    "GITHUB_OUTPUT": str(output),
                },
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(result.returncode, exit_code, result.stdout + result.stderr)
            self.assertEqual(output.read_text(), f"docs_only={str(expected).lower()}\n")

    def push(self, head, expected, exit_code=0, **overrides):
        event = {
            "ref": "refs/heads/main",
            "before": self.base,
            "after": head,
            "created": False,
            "deleted": False,
            "forced": False,
        }
        self.run_classifier("push", event | overrides, expected, exit_code)

    def verify_both_events(self, changes, expected):
        self.git("checkout", "-b", "proposal")
        for path, content in changes.items():
            self.write(path, content)
        source = self.commit()
        self.git("checkout", "main")
        self.git("merge", "--no-ff", "--no-edit", "proposal")
        pr = {"pull_request": {"base": {"sha": self.base}, "head": {"sha": source}}}
        self.run_classifier("pull_request", pr, expected)
        self.push(self.git("rev-parse", "HEAD"), expected)

    def test_documentation_only(self):
        self.verify_both_events({"README.md": "# Updated\n"}, True)

    def test_code_only(self):
        self.verify_both_events({"main.go": "package changed\n"}, False)

    def test_mixed_changes(self):
        self.verify_both_events({"README.md": "# Updated\n", "main.go": "package changed\n"}, False)

    def test_push_covers_every_commit_in_the_range(self):
        self.write("main.go", "package changed\n")
        self.commit()
        self.write("README.md", "# Updated\n")
        self.push(self.commit(), False)

    def test_unlisted_installer_markdown(self):
        self.verify_both_events({"docs/installer-policy.md": "# Policy\n"}, False)

    def test_rename_across_scope(self):
        (self.repo / "docs/insights").mkdir(parents=True)
        self.git("mv", "main.go", "docs/insights/ok-cli-runner-vs-make.md")
        self.push(self.commit(), False)

    def test_symlink_at_allowlisted_path(self):
        readme = self.repo / "README.md"
        readme.unlink()
        readme.symlink_to("main.go")
        self.push(self.commit(), False)

    def test_unavailable_range_or_mismatched_event(self):
        self.write("README.md", "# Updated\n")
        head = self.commit()
        self.push(head, False, before="a" * 40)
        self.push(head, False, after=self.base)
        self.push(head, False, forced=True)
        self.run_classifier(
            "pull_request",
            {"pull_request": {"base": {"sha": self.base}, "head": {"sha": head}}},
            False,
        )

    def test_docs_validation_fails_with_whitespace_errors(self):
        self.write("README.md", "# Updated \n")
        self.push(self.commit(), True, exit_code=1)


if __name__ == "__main__":
    unittest.main()
