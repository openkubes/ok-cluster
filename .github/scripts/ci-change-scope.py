"""Classify the exact tree checked out by the ordinary CLI CI workflow."""

import json
import os
from pathlib import Path
import re
import subprocess

# List prose files individually. Release policy, installer and security docs,
# configuration, and new paths require the full suite by default.
DOCS = {b"README.md", b"docs/insights/ok-cli-runner-vs-make.md"}


def git(*args):
    return subprocess.check_output(["git", *args], stderr=subprocess.PIPE)


def commit_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{40}", value):
        raise ValueError("Invalid event commit ID")
    return value


def documentation_diff(event_name, event):
    head = git("rev-parse", "HEAD").decode().strip()
    if event_name == "pull_request":
        pr = event["pull_request"]
        base = commit_id(pr["base"]["sha"])
        source = commit_id(pr["head"]["sha"])
        parents = git("show", "-s", "--format=%P", head).decode().split()
        if parents != [base, source]:
            return None
    elif event_name == "push":
        if event["ref"] != "refs/heads/main" or any(
            event.get(flag) is not False for flag in ("created", "deleted", "forced")
        ):
            return None
        base = commit_id(event["before"])
        if commit_id(event["after"]) != head:
            return None
        git("merge-base", "--is-ancestor", base, head)
    else:
        return None

    diff = git(
        "diff", "--raw", "--no-renames", "--no-ext-diff", "--ignore-submodules=none",
        "-z", base, head, "--",
    )
    if not diff or not diff.endswith(b"\0"):
        return None
    fields = diff[:-1].split(b"\0")
    if len(fields) % 2:
        return None

    paths = []
    for metadata, path in zip(fields[::2], fields[1::2]):
        # Accept only content edits to existing ordinary Markdown files.
        # Additions, deletions, renames, executable bits and symlinks run full CI.
        old_mode, new_mode, _, _, status = metadata.split()
        if (old_mode, new_mode, status) != (b":100644", b"100644", b"M") or path not in DOCS:
            return None
        paths.append(path.decode())
    return base, head, paths


def main():
    try:
        event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
        diff = documentation_diff(os.environ["GITHUB_EVENT_NAME"], event)
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError):
        print("Change scope could not be verified. Running full CI.")
        diff = None

    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
        print(f"docs_only={'true' if diff else 'false'}", file=output)

    if diff is None:
        print("Full CI selected.")
        return

    base, head, paths = diff
    subprocess.run(["git", "diff", "--check", base, head, "--", *paths], check=True)
    for path in paths:
        content = git("show", f"{head}:{path}").decode("utf-8")
        if not content.strip() or "\0" in content:
            raise SystemExit(f"{path}: expected nonempty UTF-8 Markdown")
    print("Validated documentation changes: " + ", ".join(paths))


if __name__ == "__main__":
    main()
