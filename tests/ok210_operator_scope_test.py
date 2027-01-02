"""Offline negative tests of the operator post-renderer and installer wiring."""
import copy
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCOPE = ROOT / "observability/ok-shared"
NS = "ok-observability"
NAME = "ok-observability-operator"
API = "rbac.authorization.k8s.io"
WORK = {"apiGroups": ["apps"], "resources": ["statefulsets"], "verbs": ["*"]}
CREDENTIALS = {"apiGroups": [""], "resources": ["configmaps", "secrets"], "verbs": ["*"]}
KEPT = {"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}
SA = {"kind": "ServiceAccount", "namespace": NS, "name": NAME}


def obj(kind, name, namespace=None, **fields):
    meta = {"name": name}
    if namespace is not None:
        meta["namespace"] = namespace
    return {"apiVersion": f"{API}/v1", "kind": kind, "metadata": meta, **fields}


def bind(kind, name, subject, role_kind="ClusterRole", namespace=None):
    return obj(kind, name + "-binding", namespace, subjects=[subject],
               roleRef={"apiGroup": API, "kind": role_kind, "name": name})


def pack(*documents):
    return yaml.safe_dump_all(documents, explicit_start=True)


class Renderer(unittest.TestCase):
    def setUp(self):
        self.role = obj("ClusterRole", NAME, rules=copy.deepcopy([WORK, CREDENTIALS, KEPT]))
        self.binding = pack(bind("ClusterRoleBinding", NAME, SA))
        self.untouched = "---\n# preserve formatting and contents\nkind: ConfigMap\napiVersion: v1\nmetadata: {name: example}\ndata: {foo: '\"bar\"'}\n"

    def run_renderer(self, source):
        return subprocess.run([os.environ.get("OPERATOR_RBAC_TEST_EXEC", str(SCOPE / "operator-rbac"))],
                              input=source.encode(), capture_output=True, timeout=15, check=False)

    def refused(self, reason, source=None):
        result = self.run_renderer(pack(self.role) + self.binding if source is None else source)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stdout, b"")
        self.assertIn(reason, result.stderr.decode())

    def test_success(self):
        other = pack(obj("ClusterRole", "other", rules=[CREDENTIALS]), bind("ClusterRoleBinding", "other", {**SA, "namespace": "other"}))
        result = self.run_renderer(self.untouched + pack(self.role) + self.binding + other)
        self.assertEqual(result.returncode, 0, result.stderr)
        output = result.stdout.decode()
        self.assertIn(self.untouched, output)
        self.assertIn(self.binding + other, output)
        docs = list(yaml.safe_load_all(output))
        self.assertEqual(docs[5]["rules"], [KEPT])
        own, zot, own_binding, zot_binding = docs[:4]
        self.assertEqual(own, obj("Role", NAME + "-managed-workloads", NS, rules=[WORK, CREDENTIALS]))
        self.assertEqual(zot, obj("Role", NAME + "-scrape-credentials", "zot", rules=[{
            "apiGroups": [""], "resources": ["secrets"], "verbs": ["get"],
            "resourceNames": ["zot-server-tls", "zot-machine-identities"],
        }]))
        for role, binding_doc in ((own, own_binding), (zot, zot_binding)):
            self.assertEqual(binding_doc["metadata"], role["metadata"])
            self.assertEqual(binding_doc["roleRef"], {"apiGroup": API, "name": role["metadata"]["name"], "kind": "Role"})
            self.assertEqual(binding_doc["subjects"], [SA])

    def test_scoped_grants_precede_the_cluster_role_and_deployment(self):
        deployment = "---\nkind: Deployment\napiVersion: apps/v1\nmetadata: {name: ok-observability-operator}\n"
        original = self.untouched + pack(self.role) + self.binding + deployment
        for source in (original, original.removeprefix("---\n"), pack(self.role).removeprefix("---\n") + deployment):
            with self.subTest(source=source[:30]):
                result = self.run_renderer(source)
                self.assertEqual(result.returncode, 0, result.stderr)
                docs = list(yaml.safe_load_all(result.stdout))
                self.assertEqual([(doc["kind"], doc["metadata"].get("namespace")) for doc in docs[:4]],
                                 [("Role", NS), ("Role", "zot"), ("RoleBinding", NS), ("RoleBinding", "zot")])
                self.assertEqual([doc["kind"] for doc in docs[4:] if doc["kind"] in {"ClusterRole", "Deployment"}],
                                 ["ClusterRole", "Deployment"])

    def test_absent_target(self):
        self.refused("missing operator ClusterRole", self.untouched)

    def test_duplicate_target(self):
        self.refused("duplicate rendered RBAC object", pack(self.role, self.role))

    def test_absent_rule(self):
        self.role["rules"].pop(0)
        self.refused("exactly one")

    def test_different_rule(self):
        self.role["rules"][1]["verbs"] = ["get"]
        self.refused("exactly one")

    def test_repeat_rule(self):
        self.role["rules"].append(WORK)
        self.refused("exactly one")

    def test_excess_rules(self):
        for groups, resource in [([""], "secrets"), ([""], "configmaps"), (["apps"], "statefulsets"),
                                 ([""], "*"), (["*"], "secrets"), (["*"], "*/scale")]:
            with self.subTest(groups=groups, resource=resource):
                self.role["rules"] = [WORK, CREDENTIALS, KEPT, {"apiGroups": groups, "resources": [resource], "verbs": ["get"]}]
                self.refused("another operator ClusterRole rule")

    def test_aggregation(self):
        self.role["aggregationRule"] = {}
        self.refused("aggregationRule")

    def test_other_grant(self):
        for subject in [SA, {"kind": "User", "name": f"system:serviceaccount:{NS}:{NAME}"},
                        *({"kind": "Group", "name": name} for name in (
                            "system:authenticated", "system:serviceaccounts", f"system:serviceaccounts:{NS}"))]:
            with self.subTest(subject=subject):
                self.refused("another role bound", pack(self.role, obj("ClusterRole", "extra", rules=[CREDENTIALS]),
                                                       bind("ClusterRoleBinding", "extra", subject)))
        self.refused("another role bound", pack(self.role, obj("Role", "extra", NS, rules=[WORK]),
                                               bind("RoleBinding", "extra", {"kind": "ServiceAccount", "name": NAME}, "Role", NS)))

    def test_other_aggregation(self):
        self.refused("another role bound", pack(self.role, obj("ClusterRole", "extra", rules=[], aggregationRule={}),
                                               bind("ClusterRoleBinding", "extra", SA)))

    def test_unresolved_role(self):
        self.refused("unrendered role", pack(self.role, bind("ClusterRoleBinding", "extra", SA)))

    def test_collision(self):
        for kind in ("Role", "RoleBinding"):
            for namespace, suffix in [(NS, "managed-workloads"), ("zot", "scrape-credentials")]:
                with self.subTest(kind=kind, namespace=namespace):
                    self.refused("already exists", pack(self.role, obj(kind, f"{NAME}-{suffix}", namespace)))

    def test_empty(self):
        self.refused("empty input", "# empty\n")

    def test_malformed(self):
        self.refused("malformed Helm", pack(self.role) + "---\nsecret-marker: [\n")

    def test_list(self):
        self.refused("Kubernetes object", pack(self.role, {"kind": "List", "apiVersion": "v1", "metadata": {}, "items": []}))

    def test_duplicate_yaml_key(self):
        self.refused("duplicate YAML mapping key", pack(self.role).replace("  name:", "  name: shadow\n  name:"))

    def test_malformed_rule(self):
        self.role["rules"].append({"apiGroups": "", "resources": ["secrets"], "verbs": ["get"]})
        self.refused("malformed RBAC resource rule")


STUB = '''#!/usr/bin/env python3
import json, os, pathlib, sys
name, *args = sys.argv
root = pathlib.Path(os.environ['MOCK_ROOT'])
name = pathlib.Path(name).name
if name == 'helm':
    with (root / 'helm.log').open('a') as log:
        log.write(json.dumps(args) + '\\n')
    if args[0] == 'template': print((root / 'render.yaml').read_text())
    if args[0] == 'list': print('[]')
    if args[0] == 'show':
        print('kind: CustomResourceDefinition\\nmetadata: {name: prometheuses.monitoring.coreos.com, annotations: {operator.prometheus.io/version: 0.93.0}}')
    if args[0] == 'upgrade': sys.exit(19)
elif name == 'kubectl' and 'get' in args and 'customresourcedefinitions' not in args:
    print('{"items": []}')
'''


class Wiring(unittest.TestCase):
    def test_only_ok_shared_metrics_and_all_helm_paths(self):
        for cluster, component in [("ok-shared", "metrics"), ("ok-mgmt", "metrics"), ("ok-shared", "standard")]:
            with self.subTest(cluster=cluster, component=component), tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp)
                source = directory / "source"
                for file in ("implementations/prometheus/values.yaml", "profiles/ok-observability-standard/values.yaml",
                             "alerting/alertmanager-values.yaml", "alerting/prometheus-rules.yaml"):
                    path = source / file
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text("kube-prometheus-stack: {grafana: {enabled: false}}\n")
                (directory / "provider.yaml").write_text("{}\n")
                (directory / "kubeconfig").touch()
                (directory / "passwords.yaml").write_text("grafanaAdminPassword: fake\nopensearchAdminPassword: fake\n")
                docs = [{"kind": kind, "metadata": {"name": kind.lower()}, "spec": {"storage": {"disableMountSubPath": True}}}
                        for kind in ("Prometheus", "Alertmanager")]
                if component == "standard":
                    docs.append({"kind": "Secret", "metadata": {"name": "ok-observability-credentials"}})
                (directory / "render.yaml").write_text(pack(*docs))
                for binary in ("kubectl", "helm", "git"):
                    path = directory / binary
                    path.write_text(STUB)
                    path.chmod(0o700)
                env = {**os.environ, "PATH": f"{directory}:{os.environ['PATH']}", "MOCK_ROOT": tmp, "CLUSTER": cluster,
                       "KUBECONFIG_PATH": str(directory / "kubeconfig"), "OK_OBSERVABILITY_PATH": str(source),
                       "OK_OBSERVABILITY_MODE": "worktree", "OBSERVABILITY_COMPONENTS": component,
                       "OBSERVABILITY_HELM_VALUES": str(directory / "provider.yaml"), "OBSERVABILITY_SECRET_SOURCE": "file",
                       "OBSERVABILITY_VALUES": str(directory / "passwords.yaml")}
                installer = os.environ.get("OPERATOR_SCOPE_TEST_INSTALLER", str(ROOT / "install-observability.sh"))
                result = subprocess.run(["bash", installer], env=env, capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(result.returncode, 19, result.stderr + result.stdout)
                commands = [json.loads(line) for line in (directory / "helm.log").read_text().splitlines()]
                actions = [args for args in commands if args[0] in ("template", "upgrade")]
                self.assertEqual([args[0] for args in actions], ["template", "template", "upgrade"])
                for args in actions:
                    names = [Path(args[i+1]).name for i, option in enumerate(args) if option == "-f"]
                    if cluster == "ok-shared" and component == "metrics":
                        self.assertEqual(names[-2:], ["values.yaml", "prometheus-operator-scope.yaml"], args)
                        self.assertIn("--post-renderer", args)
                        self.assertEqual(Path(args[args.index("--post-renderer") + 1]).name, "operator-rbac")
                    else:
                        self.assertNotIn("prometheus-operator-scope.yaml", names)
                        self.assertNotIn("--post-renderer", args)


if __name__ == "__main__":
    unittest.main(verbosity=2)
