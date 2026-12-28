#!/usr/bin/env python3
"""Test the released BYOH example on Linux or macOS with synthetic hosts."""

import importlib.util
import json
import os
from pathlib import Path
import pty
import shutil
import signal
import stat
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples/byoh-quickstart"
FIXTURE_SSH = ROOT / "tests/fixtures/byoh-quickstart/ssh.py"
SIGNED = os.environ.get("OK_QUICKSTART_TEST_SIGNED") == "1"
CLI_REVISION = "becfff5e444b23d83facd19b113a59bd37c0a5a2"
RELEASE = "sha256:f724501bcf6363cbfbae79f62a481a4cbbe370eea76db92ccfaf0bb182d65f12"
# The signed cases run against the installed CLI and the runtime its Makefile case pins. For a successor
# qualification runtime set OK_QUICKSTART_TEST_RELEASE to its index; OK_QUICKSTART_TEST_PROTECTION=1 adds the
# protection case, which needs a runtime that accepts the guided protection choice.
SIGNED_RELEASE = os.environ.get("OK_QUICKSTART_TEST_RELEASE", RELEASE)
PROTECTION = os.environ.get("OK_QUICKSTART_TEST_PROTECTION") == "1"


class QuickstartTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix="byoh-quickstart-test-")
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        self.workspace = self.root / "workspace"
        shutil.copytree(EXAMPLE, self.workspace, ignore=shutil.ignore_patterns("hosts.yaml", "installation.json", "out", "*.kubeconfig"))
        self.state = self.root / "state"
        self.state.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        executable = self.bin / "ssh"
        shutil.copyfile(FIXTURE_SSH, executable)
        executable.chmod(0o700)
        key, fingerprint = self.key("operator")
        (self.state / "operator.pub").write_text(key + "\n")
        (self.state / "operator.fingerprint").write_text(fingerprint)
        agent = self.bin / "ssh-add"
        agent.write_text('#!/bin/sh\ncat "$BYOH_FIXTURE_STATE/operator.pub"\n')
        agent.chmod(0o700)
        self.hosts = []
        for number, name in enumerate(("fixture-mgmt", "fixture-cp", "fixture-worker"), start=1):
            key, fingerprint = self.key(name)
            self.hosts.append(dict(name=name, address=f"192.0.2.{number}", key=key.split()[1], fingerprint=fingerprint))
        _, self.collector = self.key("audit")
        self.config()
        (self.workspace / "installation.json").write_text("existing unmodified installation\n")
        self.env = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}", BYOH_FIXTURE_STATE=str(self.state))
        self.env.pop("PLAN", None)
        self.env.pop("CONFIG", None)
        self.env.pop("MAKEFLAGS", None)

    def key(self, name):
        key = self.state / name
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True, timeout=5)
        public_key = key.with_suffix(".pub")
        fp = subprocess.check_output(["ssh-keygen", "-E", "sha256", "-lf", public_key], text=True, timeout=5).split()[1]
        return " ".join(public_key.read_text().split()[:2]), fp

    def config(self, split=False):
        text = "format: ok-byoh-quickstart/v1\ncluster: fixture-byoh\nssh_user: ubuntu\n"
        for number, (role, host) in enumerate(zip(("management", "control_plane", "worker"), self.hosts), start=1):
            address = host["address"]
            text += f"{role}:\n  guest_ip: {address}\n"
            endpoint = f"198.51.100.{number}" if split else address
            host.update(endpoint=endpoint, runtime_endpoint=endpoint if role == "management" else address)
            if split:
                text += f"  ssh_endpoint: {endpoint}\n"
        path = self.workspace / "hosts.yaml"
        path.write_text(text)
        path.chmod(0o600)
        (self.state / "hosts.json").write_text(json.dumps(self.hosts))

    def inaccessible_cli(self):
        # Record if any of the host-only targets accidentally invokes OK CLI.
        stub = self.bin / "ok"
        stub.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$BYOH_FIXTURE_STATE/ok-calls"\nexit 83\n')
        stub.chmod(0o700)
        self.env["XDG_DATA_HOME"] = str(self.root / "empty-cache")

    def cli_with_empty_cache(self, version):
        stub = self.bin / "ok"
        stub.write_text(
            '#!/bin/sh\n'
            f'if [ "$1" = version ]; then printf "%s\\n" "{version} {CLI_REVISION}"; exit; fi\n'
            'printf "%s\\n" "$*" >> "$BYOH_FIXTURE_STATE/ok-calls"\n'
            'exit 1\n'
        )
        stub.chmod(0o700)
        self.env["XDG_DATA_HOME"] = str(self.root / "empty-cache")

    def make(self, *args, answers=(), scenario="", succeeds=True):
        master, slave = pty.openpty() if answers else (None, subprocess.DEVNULL)
        try:
            with subprocess.Popen(["make", *args], cwd=self.workspace, stdin=slave, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True, start_new_session=True,
                                  env=dict(self.env, BYOH_FIXTURE_SCENARIO=scenario)) as child:
                if answers:
                    os.write(master, ("\n".join(answers) + "\n").encode())
                try:
                    output, _ = child.communicate(timeout=50)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.communicate()
                    raise
                self.assertEqual(child.returncode == 0, succeeds, output)
                return output
        finally:
            if master is not None:
                os.close(master)
                os.close(slave)

    def entries(self):
        return sorted(self.state.glob("*.authorization"))

    def assert_no_output(self):
        self.assertFalse((self.workspace / "out").exists())
        self.assertEqual((self.workspace / "installation.json").read_text(), "existing unmodified installation\n")

    def test_local_checks_and_prepare_in_direct_and_split_topologies(self):
        self.inaccessible_cli()
        for split in (False, True):
            with self.subTest(split=split):
                self.config(split)
                self.assertIn("fixture-worker", self.make("discover"))
                self.assertIn("Permission denied", self.make("preflight", succeeds=False))
                self.assertIn("Plan complete", self.make("prepare", "PLAN=1", answers=("prepare fixture-byoh",)))
                self.assertEqual(self.entries(), [])
                self.assertIn("PASS: prepared hosts", self.make("prepare", answers=("prepare fixture-byoh",)))
                entries = {path: path.read_bytes() for path in self.entries()}
                self.assertEqual(len(entries), 3)
                self.assertIn("root SSH already works", self.make("prepare"))
                self.assertEqual({path: path.read_bytes() for path in self.entries()}, entries)
                self.assertIn("PASS: SSH and basic host preflight", self.make("preflight"))
                for path in entries:
                    path.unlink()
        self.assertFalse((self.state / "ok-calls").exists())
        self.assertFalse((self.root / "empty-cache").exists())
        self.assert_no_output()

    def test_quickstart_stops_on_changed_key(self):
        self.inaccessible_cli()
        output = self.make("-j4", "quickstart", answers=("prepare fixture-byoh",), scenario="changed-key", succeeds=False)
        self.assertIn("Host key verification failed", output)
        self.assertNotIn("Preparation plan", output)
        self.assertEqual(self.entries(), [])
        self.assertFalse((self.state / "ok-calls").exists())
        self.assert_no_output()

    def test_ready_stops_when_preparation_is_declined(self):
        self.inaccessible_cli()
        output = self.make("-j4", "-k", "ready", answers=("no",), succeeds=False)
        self.assertIn("preparation was not approved", output)
        self.assertNotIn("PASS: SSH and basic host preflight", output)
        self.assertEqual(self.entries(), [])
        self.assertFalse((self.state / "ok-calls").exists())
        self.assert_no_output()

    def test_quickstart_stops_before_writing_if_one_host_is_blocked(self):
        self.inaccessible_cli()
        for scenario, message in (("root-policy", "requires administrator review"), ("timeout", "timed out")):
            with self.subTest(scenario=scenario):
                output = self.make("quickstart", answers=("prepare fixture-byoh",), scenario=scenario, succeeds=False)
                self.assertIn(message, output)
                self.assertNotIn("Type prepare", output)
                self.assertEqual(self.entries(), [])
        self.assertFalse((self.state / "ok-calls").exists())
        self.assert_no_output()

    def test_ready_reports_partial_application_and_stops(self):
        self.inaccessible_cli()
        output = self.make("ready", answers=("prepare fixture-byoh",), scenario="apply-failure", succeeds=False)
        self.assertIn("APPLIED fixture-mgmt", output)
        self.assertIn("authorization changed after the plan", output)
        self.assertEqual([entry.name for entry in self.entries()], ["fixture-mgmt.authorization"])
        self.assertFalse((self.state / "ok-calls").exists())
        self.assert_no_output()

    def test_ready_stops_on_standalone_preflight_failure(self):
        self.inaccessible_cli()
        output = self.make("ready", answers=("prepare fixture-byoh",), scenario="late-preflight-failure", succeeds=False)
        self.assertIn("PASS: prepared hosts", output)
        self.assertIn("fixture-worker: verify time synchronization", output)
        self.assertFalse((self.state / "ok-calls").exists())
        self.assert_no_output()

    def test_generate_prints_pinned_fetch_instructions_if_cache_is_empty(self):
        self.cli_with_empty_cache("v1.2.3")
        output = self.make("generate", succeeds=False)
        self.assertIn(f'ok installer pull "ghcr.io/openkubes/ok-installer@{RELEASE}" --version v1.2.3', output)
        self.assertEqual((self.state / "ok-calls").read_text().splitlines(), [f"installer verify {RELEASE}"])
        self.assert_no_output()

    def test_ready_stops_at_missing_v123_runtime_after_preflight(self):
        self.cli_with_empty_cache("v1.2.3")
        output = self.make("-j4", "ready", "RELEASE=untrusted", answers=("prepare fixture-byoh",), succeeds=False)
        self.assertEqual(output.count("APPLIED "), 3)
        self.assertIn("PASS: SSH and basic host preflight", output)
        self.assertIn(f'ghcr.io/openkubes/ok-installer@{RELEASE}', output)
        self.assertEqual((self.state / "ok-calls").read_text().splitlines(), [f"installer verify {RELEASE}"])
        self.assertNotIn("Type without-backup", output)
        self.assert_no_output()

    def ha(self):
        for number in (4, 5):
            name = f"fixture-cp{number}"
            key, fingerprint = self.key(name)
            ip = f"192.0.2.{number}"
            self.hosts.append(dict(name=name, address=ip, endpoint=ip, runtime_endpoint=ip,
                                   key=key.split()[1], fingerprint=fingerprint))
        self.config()
        path = self.workspace / "hosts.yaml"
        path.write_text(path.read_text().replace("control_plane:\n  guest_ip: 192.0.2.2",
            "api_ip: 10.1.1.20\ncontrol_plane:\n  - guest_ip: 192.0.2.2\n"
            "  - guest_ip: 192.0.2.4\n  - guest_ip: 192.0.2.5"))

    def test_invalid_ha_stops_before_ssh(self):
        self.ha()
        path = self.workspace / "hosts.yaml"
        valid = path.read_text()
        for line in ("api_ip: 10.1.1.20", "  - guest_ip: 192.0.2.5"):
            path.write_text(valid.replace(line, ""))
            self.make("ready", succeeds=False)
        for wrong in ("10.244.1.2", "10.96.0.1", "192.0.2.1", "8.8.8.8"):
            path.write_text(valid.replace("10.1.1.20", wrong))
            self.make("ready", succeeds=False)
        self.assertFalse((self.state / "calls").exists())
        self.assert_no_output()

    def add_collector(self, host):
        collector = dict(ssh_host=host, fingerprint=self.collector, path="/srv/okx-audit")
        with (self.workspace / "hosts.yaml").open("a") as file:
            file.write("collector: " + json.dumps(collector) + "\n")
        return collector

    def test_collector_must_be_explicit_and_valid(self):
        path = self.workspace / "hosts.yaml"
        original = path.read_text()
        for value in ("null", "{}", "{ssh_host: localhost}"):
            path.write_text(original + f"collector: {value}\n")
            self.assertIn("collector", self.make("ready", succeeds=False))
        path.write_text(original)
        self.add_collector(self.hosts[0]["address"])
        self.assertIn("separate", self.make("ready", succeeds=False))
        self.assertFalse((self.state / "calls").exists())
        self.assert_no_output()

    def test_protection_must_be_none_or_guard(self):
        path = self.workspace / "hosts.yaml"
        original = path.read_text()
        for value in ("null", "Guard", "true", "{}"):
            path.write_text(original + f"protection: {value}\n")
            self.assertIn("protection", self.make("ready", succeeds=False))
        self.assertFalse((self.state / "calls").exists())
        self.assert_no_output()
        for value in ("none", "guard"):
            path.write_text(original + f"protection: {value}\n")
            self.assertIn("fixture-cp", self.make("discover"))

    def initialize(self, out, collector=None, protection=None):
        profile = json.loads((out / "installation.json").read_text())
        if collector is None:
            self.assertNotIn("collector", profile)
        else:
            self.assertEqual(profile["collector"], collector)
        self.assertEqual(profile.get("protection"), protection)
        # Only the verified runtime cache is shared. Never activate a real operator context.
        home = self.root / "home"
        home.mkdir(mode=0o700)
        env = dict(PATH=self.env["PATH"], HOME=str(home), XDG_DATA_HOME=self.env["XDG_DATA_HOME"],
                   XDG_CONFIG_HOME=str(home / "config"), XDG_STATE_HOME=str(home / "state"))
        command = ["ok", "init", "--context", "fixture-byoh", "--inventory", str(out / "hosts.yaml"),
                   "--file", str(out / "installation.json")]
        for _ in range(2):
            result = subprocess.run(command, env=env, cwd=self.workspace, stdin=subprocess.DEVNULL,
                                    capture_output=True, text=True, timeout=90)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        context = subprocess.check_output(["ok", "context"], env=env, text=True, timeout=10)
        self.assertIn(SIGNED_RELEASE, context)
        self.assertIn("fixture-byoh", context)
        saved, = (home / "state").rglob("installations/fixture-byoh/profile.json")
        self.assertEqual(json.loads(saved.read_text()).get("protection"), protection)
        # Inspect the signed runtime's actual management configuration after init.
        day0, = (home / "state").rglob("management/day0.yaml")
        cfg = json.loads(subprocess.check_output(
            ["ruby", "-rpsych", "-rjson", "-e", "puts JSON.generate(Psych.safe_load(File.read(ARGV[0])))",
             str(day0)], text=True, timeout=10))
        self.assertIs(cfg["apiAudit"], True)
        if collector is None:
            self.assertNotIn("audit", cfg)
        else:
            self.assertEqual(cfg["audit"]["collector"], {
                "sshHost": collector["ssh_host"], "sshFingerprint": collector["fingerprint"],
                "path": collector["path"]})

    def check_optional_collector(self, host):
        collector = self.add_collector(host)
        self.make("ready", answers=("prepare fixture-byoh", "without-backup"))
        self.initialize(self.workspace / "out/fixture-byoh", collector)

    @unittest.skipUnless(SIGNED, "requires verified runtime")
    def test_signed_operator_collector(self):
        self.check_optional_collector("localhost")

    @unittest.skipUnless(SIGNED, "requires verified runtime")
    def test_signed_external_collector(self):
        self.ha()
        self.check_optional_collector("audit.example.test")

    @unittest.skipUnless(SIGNED, "requires verified runtime")
    def test_signed_ha_host_local_ready_and_init(self):
        self.ha()
        self.assertIn("fixture-cp5", self.make("discover"))
        output = self.make("ready", answers=("prepare fixture-byoh", "without-backup"))
        self.assertEqual(output.count("APPLIED "), 5)
        self.assertIn("and 10.1.1.20 from the operator", output)
        self.assertIn("existing files match", self.make("ready"))
        out = self.workspace / "out/fixture-byoh"
        inventory = (out / "hosts.yaml").read_text()
        self.assertEqual(inventory.count(": control-plane"), 3)
        self.assertEqual(inventory.count(": worker"), 1)
        self.assertIn("host: 10.1.1.20", inventory)
        self.assertNotIn("fixture-mgmt", inventory)
        self.initialize(out)

    @unittest.skipUnless(SIGNED and PROTECTION, "requires a verified runtime with the guided protection choice")
    def test_signed_guard_choice_reaches_init(self):
        with (self.workspace / "hosts.yaml").open("a") as file:
            file.write("protection: guard\n")
        self.make("ready", answers=("prepare fixture-byoh", "without-backup"))
        self.initialize(self.workspace / "out/fixture-byoh", protection="guard")

    def test_duplicate_yaml_keys_stop_before_ssh(self):
        with (self.workspace / "hosts.yaml").open("a") as config:
            config.write("cluster: duplicate\n")
        self.assertIn("duplicate mapping key", self.make("discover", succeeds=False))
        self.assertFalse((self.state / "calls").exists())

    @unittest.skipUnless(SIGNED, "set OK_QUICKSTART_TEST_SIGNED=1 to use a verified runtime")
    def test_signed_singleton_host_local_ready_and_approvals(self):
        self.make("discover")
        output = self.make("-j4", "ready", answers=("prepare fixture-byoh", "no"), succeeds=False)
        self.assertIn("APPLIED fixture-mgmt", output)
        self.assertIn("PASS: SSH and basic host preflight", output)
        self.assertIn("teardown policy was not accepted", output)
        self.assertEqual(len(self.entries()), 3)
        self.assert_no_output()
        # Reset only the fixture authorizations so both approvals are needed
        # during the successful run as well.
        for path in self.entries():
            path.unlink()
        output = self.make("-j4", "ready", answers=("prepare fixture-byoh", "without-backup"))
        order = ["fixture-mgmt via", "Type prepare fixture-byoh", "PASS: SSH and basic host preflight",
                 "Type without-backup", "Wrote out/fixture-byoh/"]
        positions = [output.index(text) for text in order]
        self.assertEqual(positions, sorted(positions))
        out = self.workspace / "out/fixture-byoh"
        profile = json.loads((out / "installation.json").read_text())
        self.assertEqual(profile["format"], "ok-installation/v1")
        self.assertNotIn("release", profile)
        self.assertNotIn("control_plane", profile)
        self.assertIn("host: 192.0.2.2", (out / "hosts.yaml").read_text())
        self.initialize(out)
        self.assertIs(profile["destroy_without_backup"], True)
        self.assertIn("workloads:", (out / "hosts.yaml").read_text())
        for path in out.iterdir():
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual((self.workspace / "installation.json").read_text(), "existing unmodified installation\n")
        self.assertIn("existing files match", self.make("generate"))
        (out / "hosts.yaml").write_text("# drift\n")
        self.assertIn("generated files differ", self.make("generate", succeeds=False))


class GuestAuthorizationTest(unittest.TestCase):
    def test_append_preserves_authorizations_and_rejects_stale_file(self):
        spec = importlib.util.spec_from_file_location("prepare_host", EXAMPLE / "prepare_host.py")
        guest = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(guest)
        with tempfile.TemporaryDirectory(prefix="byoh-authorization-test-") as name:
            auth = Path(name) / ".ssh" / "authorized_keys"
            auth.parent.mkdir(mode=0o700)
            old = b'from="192.0.2.5",restrict ssh-ed25519 existing-key'
            added = b'restrict,from="192.0.2.200" ssh-ed25519 operator-key'
            auth.write_bytes(old)
            auth.chmod(0o640)
            guest.append_key(auth, old, added)
            expected = old + b"\n" + added + b"\n"
            self.assertEqual(auth.read_bytes(), expected)
            self.assertEqual(stat.S_IMODE(auth.stat().st_mode), 0o640)
            with self.assertRaisesRegex(SystemExit, "changed"):
                guest.append_key(auth, old, added)
            link = auth.with_name("symlink")
            link.symlink_to(auth)
            with self.assertRaises(OSError):
                guest.append_key(link, expected, added)
            self.assertEqual(auth.read_bytes(), expected)


if __name__ == "__main__":
    unittest.main(verbosity=2)
