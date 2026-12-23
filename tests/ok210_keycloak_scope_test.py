#!/usr/bin/env python3
"""Exercise the pinned-tree Keycloak preflight with stubbed tools only."""
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
INSTALLER = pathlib.Path(os.getenv("OK210_TEST_KEYCLOAK_INSTALLER", ROOT / "install-keycloak.sh"))
SHA = "f" * 40
UID = "11111111-2222-3333-4444-555555555555"
STUB = '''import json, os, pathlib, sys
name = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
if name == 'git':
    if 'rev-parse' in args: print(os.environ['FIXTURE_SHA'])
    elif 'status' not in args: sys.exit(22)
elif name in ('kubectl', 'make'):
    with open(os.environ['FIXTURE_CALLS'], 'a') as output:
        print(json.dumps([name, *args]), file=output)
    if name == 'kubectl' and 'get' in args:
        print(os.environ['FIXTURE_WORKLOAD_UID'])
else:
    sys.exit(23)
'''


class KeycloakScope(unittest.TestCase):
    def invoke(self, *, supported, uid, cluster="ok-shared", live_uid=UID):
        with tempfile.TemporaryDirectory() as temporary:
            tmp = pathlib.Path(temporary)
            tools = tmp / "bin"
            tools.mkdir()
            for name in ("git", "kubectl", "make", "helm", "python3", "tar", "flock", "jq", "openssl", "curl"):
                exe = tools / name
                exe.write_text(f"#!{sys.executable}\n" + STUB)
                exe.chmod(0o700)
                if name == "flock":
                    exe.write_text("#!/bin/bash\nexit 0\n")
            cache = tmp / "cache"
            ref = cache / SHA
            makefile = ref / "platform/identity/keycloak/Makefile"
            makefile.parent.mkdir(parents=True)
            makefile.touch()
            (ref / ".ok-cluster-cache-ready").write_text(SHA)
            source = tmp / "source"
            for tree in (source, ref) if supported else (source,):
                scope = tree / "platform/database/cnpg/ok-shared-scope"
                scope.mkdir(parents=True)
                (scope / "apply.sh").write_text("#!/bin/bash\nexit 0\n")
            chart = tmp / "chart"
            chart.mkdir()
            kubeconfig = tmp / "fixture.kubeconfig"
            kubeconfig.touch()
            manifest = tmp / "cnpg.yaml"
            manifest.touch()
            calls = tmp / "calls"
            env = dict(os.environ, PATH=f"{tools}:{os.environ['PATH']}", CLUSTER=cluster,
                       KUBECONFIG_PATH=str(kubeconfig), MGMT_KUBECONFIG=str(kubeconfig), OPENKUBES_PATH=str(source),
                       OK_KEYCLOAK_MODE="pinned", OK_KEYCLOAK_REF="fixture-ref", OK_KEYCLOAK_CACHE=str(cache),
                       CHART_DIR=str(chart), CNPG_MANIFEST=str(manifest), CNPG_SCOPE_UID=uid,
                       FIXTURE_SHA=SHA, FIXTURE_CALLS=str(calls), FIXTURE_WORKLOAD_UID=live_uid)
            p = subprocess.run(["bash", str(INSTALLER)], env=env, capture_output=True, text=True, timeout=10)
            return p, [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []

    def test_refuses_old_pinned_tree_despite_new_source_checkout(self):
        p, calls = self.invoke(supported=False, uid=UID)
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("resolved openkubes revision predates", p.stderr)
        self.assertFalse(calls)

    def test_refuses_missing_uid_before_precheck(self):
        p, calls = self.invoke(supported=True, uid="")
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("CNPG_SCOPE_UID must be", p.stderr)
        self.assertFalse(calls)

    def test_passes_uid_to_pinned_tree(self):
        p, calls = self.invoke(supported=True, uid=UID)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual([call[0] for call in calls[:3]], ["kubectl"] * 3)
        self.assertIn("get", calls[0])
        self.assertTrue(all("wait" in call for call in calls[1:3]))
        makes = [call for call in calls if call[0] == "make"]
        self.assertIn("database", [call[-1] for call in makes])
        self.assertTrue(all(f"CNPG_SCOPE_UID={UID}" in call and SHA in call[2] for call in makes))

    def test_refuses_malformed_or_wrong_live_uid_before_management_precheck(self):
        p, calls = self.invoke(supported=True, uid="not-a-uuid")
        self.assertEqual(p.returncode, 2)
        self.assertFalse(calls)
        p, calls = self.invoke(supported=True, uid=UID, live_uid="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        self.assertEqual(p.returncode, 2)
        self.assertIn("does not match", p.stderr)
        self.assertEqual(len(calls), 1)
        self.assertIn("get", calls[0])

    def test_other_cluster_keeps_legacy_path_without_uid(self):
        p, calls = self.invoke(supported=False, uid="", cluster="other")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertTrue(any(call[0] == "make" and call[-1] == "database" for call in calls))
        self.assertFalse(any(arg.startswith("CNPG_SCOPE_UID=") for call in calls for arg in call))


if __name__ == "__main__":
    unittest.main()
