#!/usr/bin/env python3
"""Reject a Cilium downgrade before the Ubuntu installer invokes Helm."""

import argparse
import json
import re
import subprocess
import sys

from prepare_cilium_chart import VERSION


def version_key(version: str) -> tuple:
    match = re.fullmatch(
        r"v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
        r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?",
        version,
    )
    if not match:
        raise ValueError("chart version is not SemVer")
    major, minor, patch, prerelease = match.groups()
    identifiers = []
    for part in prerelease.split(".") if prerelease else ():
        if part.isdigit():
            if len(part) > 1 and part.startswith("0"):
                raise ValueError("invalid numeric prerelease identifier")
            identifiers.append((0, int(part)))
        else:
            identifiers.append((1, part))
    return (int(major), int(minor), int(patch), prerelease is None, tuple(identifiers))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kubeconfig", required=True)
    args = parser.parse_args()
    try:
        result = subprocess.run(
            ["helm", "status", "cilium", "-n", "kube-system", "--kubeconfig", args.kubeconfig, "-o", "json"],
            capture_output=True, text=True, timeout=30,
        )
        if result.returncode:
            errors = result.stderr.strip().splitlines()
            if errors and errors[-1] == "Error: release: not found":
                return 0
            raise ValueError("helm status failed")
        installed = json.loads(result.stdout)["chart"]["metadata"]["version"]
        if version_key(installed) > version_key(VERSION):
            print(
                f"Refusing to downgrade Cilium from chart {installed} to pinned chart {VERSION}. "
                "Align the Cilium chart pin with the installed release before retrying.",
                file=sys.stderr,
            )
            return 1
    except (OSError, subprocess.TimeoutExpired, KeyError, TypeError, ValueError) as error:
        print(f"Refusing Cilium install: cannot determine the installed Cilium chart version ({error}).", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
