#!/usr/bin/env python3
"""Stand in for SSH without reaching any real host."""

import json
import os
from pathlib import Path
import shlex
import sys


args = sys.argv[1:]
user, endpoint, command = args[-3:]
state = Path(os.environ["BYOH_FIXTURE_STATE"])
log = Path(args[args.index("-E") + 1])
scenario = os.environ.get("BYOH_FIXTURE_SCENARIO", "")
for host in json.loads((state / "hosts.json").read_text()):
    if endpoint in (host["address"], host["endpoint"]):
        break
else:
    sys.exit(f"unexpected fixture endpoint {endpoint}")

name = host["name"]
assert "HostKeyAlgorithms=ssh-ed25519" in args
assert "UpdateHostKeys=no" in args
assert "ForwardAgent=no" in args
assert "ControlPath=none" in args
log.write_text(f"debug1: Server host key: ssh-ed25519 {host['fingerprint']}\n")

if command.startswith("set -eu"):
    assert "-F" not in args and endpoint == host["endpoint"]
    assert "StrictHostKeyChecking=ask" in args or "StrictHostKeyChecking=yes" in args
    if scenario == "changed-key" and name == "fixture-worker":
        log.write_text("WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\nHost key verification failed.\n")
        sys.exit(255)
    with (state / "calls").open("a") as calls:
        calls.write(f"discover {name}\n")
    print(name)
    print("ubuntu 24.04 amd64")
    print("ssh-ed25519 " + host["key"])
    print(json.dumps([{"ifname": "eth0", "addr_info": [{"local": host["address"]}]}]))
    sys.exit(0)

assert endpoint == host["runtime_endpoint"]
assert "-F" in args and "StrictHostKeyChecking=yes" in args and "BatchMode=yes" in args
pins = next(Path(argument.split("=", 1)[1]) for argument in args if argument.startswith("UserKnownHostsFile="))
assert pins.read_text() == f"{endpoint} ssh-ed25519 {host['key']}\n"
entry = state / f"{name}.authorization"

if command.startswith("sudo "):
    words = shlex.split(command)
    assert words[:7] == ["sudo", "-n", "-k", "/usr/bin/python3", "-I", "-B", "-c"]
    operation, account, key, marker, expected, connection = words[8:]
    assert account == "ubuntu" and connection == "$SSH_CONNECTION"
    with (state / "calls").open("a") as calls:
        calls.write(f"{operation} {name}\n")
    if scenario == "root-policy" and name == "fixture-worker":
        print("effective root SSH policy (no) requires administrator review", file=sys.stderr)
        sys.exit(1)
    if operation == "apply":
        assert expected == name
        if scenario == "apply-failure" and name == "fixture-cp":
            sys.exit("authorization changed after the plan")
        with entry.open("x") as output:
            output.write(f'restrict,from="192.0.2.200" {key} {marker}\n')
    else:
        assert operation == "inspect" and not expected
    print(json.dumps({"snapshot": name, "source": "192.0.2.200", "root_login": "prohibit-password"}))
    sys.exit(0)

if scenario == "timeout" and name == "fixture-worker":
    print(f"ssh: connect to host {endpoint} port 22: Operation timed out", file=sys.stderr)
    sys.exit(255)
if user == "root" and not entry.exists():
    print(f"root@{endpoint}: Permission denied (publickey).", file=sys.stderr)
    sys.exit(255)

operator_fingerprint = (state / "operator.fingerprint").read_text().strip()
with log.open("a") as trace:
    trace.write(f'debug1: Server accepts key: fixture ED25519 {operator_fingerprint} agent\n')
    trace.write('Authenticated to fixture using "publickey".\n')
print("0" if user == "root" else "1000")
if user == "root" and scenario == "late-preflight-failure" and name == "fixture-worker":
    checks = state / "worker-root-checks"
    count = int(checks.read_text()) + 1 if checks.exists() else 1
    checks.write_text(str(count))
    # Apply verifies the guest once, then prepare runs its final preflight.
    # Fail the standalone preflight that quickstart invokes afterwards.
    print("yes" if count <= 2 else "no")
else:
    print("yes")
