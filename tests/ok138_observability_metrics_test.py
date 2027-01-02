#!/usr/bin/env python3
"""Offline positive and negative tests for the OK-138 metrics-only installer."""

from __future__ import annotations

import ast
import copy
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
VERIFIER = ROOT / "scripts" / "verify_observability_metrics.py"
SPEC = importlib.util.spec_from_file_location("metrics_verifier", VERIFIER)
assert SPEC and SPEC.loader
verifier = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verifier)


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)
    print(f"PASS {message}")


def expect_rejected(function, expected: str, message: str) -> None:
    try:
        function()
    except verifier.VerificationError as error:
        check(expected in str(error), f"{message}: {error}")
    else:
        raise AssertionError(f"guard accepted violation: {message}")


def values(grafana_enabled: bool = False) -> dict:
    return {
        "kube-prometheus-stack": {
            "fullnameOverride": "ok-observability",
            "grafana": {"enabled": grafana_enabled},
        }
    }


def prometheus_document() -> dict:
    return {
        "apiVersion": "monitoring.coreos.com/v1",
        "kind": "Prometheus",
        "metadata": {"name": "ok-observability-prometheus"},
    }


def alertmanager_document() -> dict:
    return {
        "apiVersion": "monitoring.coreos.com/v1",
        "kind": "Alertmanager",
        "metadata": {"name": "ok-observability-alertmanager"},
    }


def metrics_documents(*extra: dict) -> list[dict]:
    return [prometheus_document(), alertmanager_document(), *extra]


class FakePortForward:
    def __init__(self) -> None:
        self.returncode = None

    def poll(self):
        return self.returncode

    def communicate(self):
        return "", ""

    def terminate(self):
        self.returncode = 0

    def wait(self, timeout=None):
        self.returncode = 0
        return 0

    def kill(self):
        self.returncode = -9


SERVICE = {"spec": {"ports": [{"name": "http-web", "port": 9090}]}}
UP_TARGET = {
    "health": "up",
    "labels": {"namespace": "zot", "job": "zot", "instance": "zot:5000"},
    "discoveredLabels": {
        "__meta_kubernetes_namespace": "zot",
        "__meta_kubernetes_service_name": "zot",
    },
    "scrapePool": "serviceMonitor/zot/zot/0",
    "scrapeUrl": "http://zot.zot.svc:5000/metrics",
}
DOWN_TARGET = {**UP_TARGET, "health": "down"}


def api_payload(target, result=None):
    targets = {
        "status": "success",
        "data": {"activeTargets": [target]},
    }
    query = {
        "status": "success",
        "data": {"resultType": "vector", "result": result or []},
    }
    return targets, query


def run_live_with(responses, monotonic_values):
    with (
        mock.patch.object(verifier, "kubectl_json", return_value=SERVICE),
        mock.patch.object(verifier, "available_port", return_value=19090),
        mock.patch.object(verifier.subprocess, "Popen", return_value=FakePortForward()),
        mock.patch.object(verifier, "api_json", side_effect=responses),
        mock.patch.object(verifier.time, "monotonic", side_effect=monotonic_values),
        mock.patch.object(verifier.time, "sleep", return_value=None),
    ):
        verifier.live_check(
            "ok-observability",
            "ok-observability-prometheus",
            "zot",
            "zot",
            r"zot_.+",
            1,
        )


PROMETHEUS_VOLUME = "prometheus-ok-observability-prometheus-db"
ALERTMANAGER_VOLUME = "alertmanager-ok-observability-alertmanager-db"
PROMETHEUS_CLAIM = f"{PROMETHEUS_VOLUME}-prometheus-ok-observability-prometheus-0"
ALERTMANAGER_CLAIM = f"{ALERTMANAGER_VOLUME}-alertmanager-ok-observability-alertmanager-0"
def storage_documents() -> list[dict]:
    """The storage fields of the chart, plus subPath mounts that must stay allowed."""
    documents = metrics_documents()
    for document in documents:
        document["metadata"]["namespace"] = "ok-observability"
        document["spec"] = {"storage": {"disableMountSubPath": True, "volumeClaimTemplate": {"spec": {}}}}
    documents[0]["spec"]["initContainers"] = [
        {"name": "fix", "volumeMounts": [{"name": PROMETHEUS_VOLUME, "mountPath": "/prometheus"}]}
    ]
    documents[1]["spec"]["volumeMounts"] = [
        {"name": "web-config", "mountPath": "/etc/web", "subPath": "web-config.yaml"}
    ]
    return documents


RELEASE = {
    "meta.helm.sh/release-name": "monitoring",
    "meta.helm.sh/release-namespace": "ok-observability",
}


def live_object(name, whole=True, annotations=None, namespace="ok-observability", storage=None):
    return {
        "metadata": {"name": name, "namespace": namespace, "annotations": annotations or {}},
        "spec": {"storage": {"disableMountSubPath": whole, "volumeClaimTemplate": {"spec": {}}, **(storage or {})}},
    }


def workload(name, volume, status=None, **path):
    mounts = [{"name": volume, **path}, {"name": "config", "subPath": "file"}]
    return {
        "metadata": {"name": name, "namespace": "ok-observability", "generation": 2},
        "status": status or {"observedGeneration": 2, "currentRevision": "a", "updateRevision": "a"},
        "spec": {
            "volumeClaimTemplates": [{"metadata": {"name": volume}}],
            "template": {"spec": {"containers": [{"volumeMounts": mounts}]}},
        },
    }


PROMETHEUS_SET = workload("prometheus-ok-observability-prometheus", PROMETHEUS_VOLUME)
ALERTMANAGER_SET = workload("alertmanager-ok-observability-alertmanager", ALERTMANAGER_VOLUME)
OLD_PROMETHEUS_SET = workload(
    "prometheus-ok-observability-prometheus", PROMETHEUS_VOLUME, subPath="prometheus-db"
)


def fake_kubectl(
    prometheuses=(), alertmanagers=(), sets=(PROMETHEUS_SET, ALERTMANAGER_SET), claims=(),
    crds=True, answers=None, calls=None,
):
    """Answer reads like kubectl; answers replaces the reply for a resource."""

    def run(command, **options):
        if calls is not None:
            calls.append((command, options))
        # kubectl accepts only global flags before the verb.
        verb = command.index("get")
        assert all(flag.startswith("--request-timeout=") for flag in command[1:verb]), command
        assert options["timeout"]
        for resource, answer in (answers or {}).items():
            if resource in command:
                if isinstance(answer, Exception):
                    raise answer
                return subprocess.CompletedProcess(command, *answer)
        if "customresourcedefinitions" in command:
            assert "--ignore-not-found" in command
            value = {"kind": "CustomResourceDefinition"} if crds else None
        elif "persistentvolumeclaims" in command:
            value = {"items": [{"metadata": {"name": name, "namespace": "ok-observability"}} for name in claims]}
        elif "statefulsets.apps" in command:
            value = {"items": list(sets)}
        else:
            assert crds, "queried a custom resource whose CRD is missing"
            assert "--all-namespaces" in command
            prometheus = "prometheuses.monitoring.coreos.com" in command
            value = {"items": list(prometheuses if prometheus else alertmanagers)}
        return subprocess.CompletedProcess(command, 0, json.dumps(value) if value else "", "")

    return run


def guard_storage(accepted="", documents=None, **state):
    with mock.patch.object(verifier.subprocess, "run", side_effect=fake_kubectl(**state)):
        verifier.storage_guard(
            storage_documents() if documents is None else documents,
            "monitoring",
            "ok-observability",
            "cluster-a",
            accepted,
        )


def kubectl_syntax_test() -> None:
    """The real kubectl must reach the network with every command of the check."""
    kubectl = shutil.which("kubectl")
    if not kubectl:
        print("SKIP kubectl is not installed; its argument order is not checked")
        return
    calls: list = []
    guard_storage(calls=calls)
    with tempfile.TemporaryDirectory() as directory:
        config = Path(directory) / "config"
        config.write_text(json.dumps({
            "apiVersion": "v1", "kind": "Config", "current-context": "c",
            "clusters": [{"name": "c", "cluster": {"server": "http://127.0.0.1:1"}}],
            "contexts": [{"name": "c", "context": {"cluster": "c"}}],
        }), encoding="utf-8")
        for command, _ in calls:
            completed = subprocess.run(
                [kubectl, *command[1:]], env={**os.environ, "KUBECONFIG": str(config), "HOME": directory},
                check=False, capture_output=True, text=True, timeout=30,
            )
            check(
                completed.returncode != 0 and "127.0.0.1:1 was refused" in completed.stderr,
                f"kubectl accepts the arguments: {' '.join(command[1:])}",
            )


def storage_tests() -> None:
    def changed(change):
        documents = storage_documents()
        change(*documents)
        return documents

    def add_mount(field, **path):
        mount = {"name": PROMETHEUS_VOLUME, "mountPath": "/prometheus", **path}
        return lambda prometheus, _: prometheus["spec"].update({field: [{"volumeMounts": [mount]}]})

    old_values = {"subPath": "prometheus-db"}
    renamed = {"metadata": {"name": "data"}}
    unnamespaced = changed(lambda p, a: (p["metadata"].pop("namespace"), a["metadata"].pop("namespace")))
    for message, documents, expected in (
        ("an old render", changed(lambda p, a: (p["spec"].pop("storage"), a["spec"].pop("storage"))), "Prometheus/ok-observability-prometheus does not set"),
        ("a Prometheus without the setting", changed(lambda p, _: p["spec"].pop("storage")), "Prometheus/ok-observability-prometheus does not set"),
        ("an Alertmanager without the setting", changed(lambda _, a: a["spec"].pop("storage")), "Alertmanager/ok-observability-alertmanager does not set"),
        ("the setting as a string", changed(lambda p, _: p["spec"]["storage"].update(disableMountSubPath="true")), "does not set"),
        ("old initContainers from provider values", changed(add_mount("initContainers", **old_values)), "remove old initContainers"),
        ("a container with subPath", changed(add_mount("containers", **old_values)), "with a subPath"),
        ("a data mount with subPathExpr", changed(add_mount("initContainers", subPathExpr="$(POD)")), "with a subPath"),
        ("a top-level data mount with subPath", changed(lambda _, a: a["spec"].update(volumeMounts=[{"name": ALERTMANAGER_VOLUME, "subPath": "x"}])), "with a subPath"),
        ("a renamed data volume with subPath", changed(lambda _, a: (a["spec"]["storage"].update(volumeClaimTemplate=renamed), a["spec"].update(volumeMounts=[{"name": "data", "subPath": "x"}]))), "with a subPath"),
        ("a missing Alertmanager", storage_documents()[:1], "0 Alertmanager objects"),
        ("a second Prometheus", [*storage_documents(), storage_documents()[0]], "2 Prometheus objects"),
        ("an empty render", [None], "0 Prometheus objects"),
        ("a Prometheus in another namespace", changed(lambda p, _: p["metadata"].update(namespace="other")), "not in namespace ok-observability"),
        ("an Alertmanager in another namespace", changed(lambda _, a: a["metadata"].update(namespace="other")), "not in namespace ok-observability"),
    ):
        # Acceptance must never allow the way back to a subPath.
        expect_rejected(
            lambda: guard_storage("cluster-a", documents), expected, f"storage check rejects {message}"
        )

    whole = {
        "prometheuses": [live_object("ok-observability-prometheus")],
        "alertmanagers": [live_object("ok-observability-alertmanager")],
    }
    claims = (PROMETHEUS_CLAIM, ALERTMANAGER_CLAIM)
    calls: list = []
    guard_storage(crds=False, sets=(), calls=calls)
    check(len(calls) == 4, "storage check accepts a fresh cluster and only reads, with a timeout")
    guard_storage(sets=())
    check(True, "storage check accepts CRDs without an installation")
    guard_storage(sets=(), claims=("data-other-0", "x-prometheus-other-0"))
    check(True, "storage check ignores claims of other workloads")
    guard_storage(claims=claims, **whole)
    guard_storage(claims=claims, documents=unnamespaced, **whole)
    check(True, "storage check accepts an installation that already uses whole volumes")
    guard_storage(sets=(), **whole)
    check(True, "storage check accepts custom resources that never had a volume")
    foreign = live_object("other", annotations={**RELEASE, "meta.helm.sh/release-name": "other"})
    elsewhere = live_object("else", annotations={**RELEASE, "meta.helm.sh/release-namespace": "other"})
    guard_storage(
        prometheuses=[*whole["prometheuses"], foreign, elsewhere, live_object("unmanaged")],
        alertmanagers=whole["alertmanagers"],
        sets=(PROMETHEUS_SET, ALERTMANAGER_SET, workload("prometheus-other", "data", subPath="x")),
        claims=claims,
    )
    check(True, "storage check ignores other releases in the namespace")

    old_prometheus = live_object("ok-observability-prometheus", whole=False)
    old_alertmanager = live_object("ok-observability-alertmanager", whole=False)
    no_template = changed(lambda p, _: p["spec"]["storage"].pop("volumeClaimTemplate"))
    new_template = changed(lambda p, _: p["spec"]["storage"].update(volumeClaimTemplate=renamed))
    shard = {**OLD_PROMETHEUS_SET, "metadata": {**OLD_PROMETHEUS_SET["metadata"], "name": "prometheus-ok-observability-prometheus-shard-1"}}
    at_risk = (
        ("an old installation", {"prometheuses": [old_prometheus], "alertmanagers": [old_alertmanager], "claims": claims}, "Alertmanager/ok-observability-alertmanager mounts"),
        ("only an old Prometheus", {**whole, "prometheuses": [old_prometheus]}, "Prometheus/ok-observability-prometheus mounts"),
        ("only an old Alertmanager", {**whole, "alertmanagers": [old_alertmanager]}, "Alertmanager/ok-observability-alertmanager mounts"),
        ("the live setting as a string", {**whole, "prometheuses": [live_object("ok-observability-prometheus", whole="true")]}, "Prometheus/"),
        ("claims without their owners", {"sets": (), "claims": claims}, f"PVC {PROMETHEUS_CLAIM} is not used"),
        ("claims with a leftover StatefulSet", {"claims": claims}, f"PVC {PROMETHEUS_CLAIM} is not used"),
        ("claims without their StatefulSet", {**whole, "sets": (ALERTMANAGER_SET,), "claims": claims}, f"PVC {PROMETHEUS_CLAIM} is not used"),
        ("a claim without CRDs", {"sets": (), "claims": claims[1:], "crds": False}, f"PVC {ALERTMANAGER_CLAIM} is not used"),
        ("a claim of a second shard", {"sets": (), "claims": (PROMETHEUS_CLAIM[:-2] + "-shard-1-0",)}, "shard-1-0 is not used"),
        ("a renamed Prometheus of this release", {**whole, "prometheuses": [live_object("before", annotations=RELEASE)]}, "removes Prometheus/before"),
        ("a Prometheus of this release in another namespace", {"sets": (), "prometheuses": [live_object("ok-observability-prometheus", annotations=RELEASE, namespace="before")]}, "removes Prometheus/ok-observability-prometheus in namespace before"),
        ("an Alertmanager of this release in another namespace", {"sets": (), "alertmanagers": [live_object("ok-observability-alertmanager", annotations=RELEASE, namespace="before")]}, "removes Alertmanager/ok-observability-alertmanager in namespace before"),
        ("a setting that is not applied yet", {**whole, "sets": (OLD_PROMETHEUS_SET, ALERTMANAGER_SET)}, "StatefulSet/prometheus-ok-observability-prometheus mounts"),
        ("a shard that is not updated yet", {**whole, "sets": (PROMETHEUS_SET, ALERTMANAGER_SET, shard)}, "prometheus-shard-1 mounts"),
        ("a renamed claim template", {**whole, "documents": new_template}, f"stops using volume {PROMETHEUS_VOLUME}"),
        ("a render without a claim template", {**whole, "documents": no_template}, f"stops using volume {PROMETHEUS_VOLUME}"),
    )
    for index, kind in enumerate(("prometheus", "alertmanager")):
        name, volume = f"ok-observability-{kind}", f"{kind}-ok-observability-{kind}-db"
        for key in ("emptyDir", "ephemeral"):
            # {} is a real choice for the operator, although Python treats it as false.
            render = changed(lambda *both: both[index]["spec"]["storage"].update({key: {}}))
            without_claim = {**workload(f"{kind}-{name}", volume)}
            without_claim["spec"] = {**without_claim["spec"], "volumeClaimTemplates": []}
            other_set = (ALERTMANAGER_SET, PROMETHEUS_SET)[index]
            at_risk += (
                (f"a render of {name} with {key}", {**whole, "documents": render}, f"stops using volume {volume}"),
                (
                    f"claims next to a live {name} with {key}",
                    {**whole, f"{kind}{'es' if index == 0 else 's'}": [live_object(name, storage={key: {}})],
                     "sets": (without_claim, other_set), "claims": claims},
                    f"{volume}-{kind}-{name}-0 is not used",
                ),
            )
            guard_storage(documents=changed(lambda *both: both[index]["spec"]["storage"].update({key: None})), claims=claims, **whole)
    check(True, "storage check ignores emptyDir and ephemeral that are null")

    for message, state, expected in at_risk:
        expect_rejected(lambda: guard_storage(**state), expected, f"storage check stops for {message}")
        expect_rejected(
            lambda: guard_storage("cluster-b", **state), "OBSERVABILITY_ACCEPT_STORAGE_RESET=cluster-a", f"acceptance for another cluster does not cover {message}"
        )
        guard_storage("cluster-a", **state)
    check(True, "storage check continues when the reset is accepted for this cluster")

    for message, status in (
        ("old Pods remain", {"observedGeneration": 2, "currentRevision": "a", "updateRevision": "b"}),
        ("the controller is behind", {"observedGeneration": 1, "currentRevision": "a", "updateRevision": "a"}),
        ("there is no status yet", {"replicas": 0}),
    ):
        moving = workload("prometheus-ok-observability-prometheus", PROMETHEUS_VOLUME, status)
        state = {**whole, "sets": (moving, ALERTMANAGER_SET)}
        expect_rejected(
            lambda: guard_storage(**state),
            "rollout of StatefulSet/prometheus-ok-observability-prometheus is not finished; wait for it, or accept if it is stuck",
            f"storage check stops while {message}",
        )
        guard_storage("cluster-a", **state)
    check(True, "storage check lets an accepted install repair a stuck rollout")
    moving = workload("prometheus-other", "data", {"replicas": 0})
    guard_storage(**{**whole, "sets": (PROMETHEUS_SET, ALERTMANAGER_SET, moving)})
    check(True, "storage check ignores the rollout of other workloads")

    for resource in (
        "customresourcedefinitions", "persistentvolumeclaims", "statefulsets.apps",
        "prometheuses.monitoring.coreos.com", "alertmanagers.monitoring.coreos.com",
    ):
        for message, answer, expected in (
            ("a failed query", (1, "", "Forbidden"), "failed: Forbidden"),
            ("a timeout", subprocess.TimeoutExpired("kubectl", 30), "timed out"),
            ("invalid JSON", (0, "{", ""), "invalid JSON"),
        ):
            expect_rejected(
                lambda: guard_storage("cluster-a", answers={resource: answer}), expected, f"storage check treats {message} of {resource} as an error"
            )
    for message, answer in (
        ("no output", ""), ("no object", "[]"), ("no items", "{}"), ("null items", '{"items": null}'),
        ("items that are no list", '{"items": {}}'), ("an item without a name", '{"items": [{"metadata": {}}]}'), ("an item that is no object", '{"items": [null]}'),
    ):
        expect_rejected(
            lambda: guard_storage("cluster-a", answers={"persistentvolumeclaims": (0, answer, "")}), "list of persistentvolumeclaims", f"storage check rejects a list with {message}"
        )


STUB = """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
name, arguments = Path(sys.argv[0]).name, sys.argv[1:]
root = Path(os.environ["STUB_ROOT"])
with (root / "calls").open("a") as log:
    log.write(json.dumps([name, *arguments]) + "\\n")
if name == "helm" and arguments[0] == "template":
    values = Path(arguments[-1])
    with (root / "values").open("a") as log:
        log.write(json.dumps([str(values), oct(values.stat().st_mode & 0o777), values.read_text()]) + "\\n")
    (root / "provider.yaml").write_text("edited: later\\n")
    print((root / "render").read_text())
elif name == "helm" and arguments[0] == "list":
    assert arguments[1:] == ["--namespace", "ok-observability", "--all", "--filter", "^ok-observability-standard$", "--output", "json"]
    print(os.environ["STUB_RELEASES"])
    sys.exit(os.environ["STUB_RELEASES"] == "denied")
elif name == "helm" and arguments[0] == "show":
    print((root / "crds").read_text())
elif name == "kubectl" and "podmonitors.monitoring.coreos.com" in arguments:
    print((root / "live-crds").read_text())
elif name == "kubectl" and "customresourcedefinitions" in arguments:
    if os.environ["STUB_LIVE"] == "old":
        print('{"kind": "CustomResourceDefinition"}')
elif name == "kubectl" and "prometheuses.monitoring.coreos.com" in arguments:
    print('{"items": [{"metadata": {"namespace": "ok-observability", "name": "ok-observability-prometheus"}}]}')
elif name == "kubectl" and "get" in arguments:
    print('{"items": []}')
elif name == "kubectl":
    sys.exit(9)  # The first write: far enough for this test.
"""


def installer_storage_tests() -> None:
    """Run the real installer with stubbed helm and kubectl, up to its first write."""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        source = root / "source"
        for path in (
            "implementations/prometheus/values.yaml",
            "alerting/prometheus-rules.yaml",
            "alerting/alertmanager-values.yaml",
            "profiles/ok-observability-standard/values.yaml",
        ):
            (source / path).parent.mkdir(parents=True, exist_ok=True)
            (source / path).write_text("{}\n", encoding="utf-8")
        binaries = root / "bin"
        binaries.mkdir()
        for name in ("helm", "kubectl"):
            (binaries / name).write_text(STUB, encoding="utf-8")
            (binaries / name).chmod(0o755)
        (root / "kubeconfig").touch()
        (root / "passwords.yaml").write_text(
            "grafanaAdminPassword: a\nopensearchAdminPassword: b\n", encoding="utf-8"
        )
        render = storage_documents()
        old_render = copy.deepcopy(render)
        old_render[0]["spec"].pop("storage")

        def crds(**versions):
            return [
                {"kind": "CustomResourceDefinition", "metadata": {"name": f"{name}.monitoring.coreos.com",
                 "annotations": {"operator.prometheus.io/version": version} if version else {}}}
                for name, version in versions.items()
            ]

        shipped = crds(podmonitors="0.93.0", prometheuses="0.93.0")

        def install(component, live, accepted, documents, chart_crds=shipped, live_crds=shipped, releases="[]"):
            # Real schemas contain `- =`, which the safe YAML loader rejects.
            (root / "crds").write_text(
                verifier.yaml.safe_dump_all([*chart_crds, {"enum": []}]).replace("enum: []", "enum:\n- ="), encoding="utf-8"
            )
            # kubectl prints one object, a List, or nothing at all.
            (root / "live-crds").write_text(
                live_crds if isinstance(live_crds, str) else json.dumps(live_crds[0] if len(live_crds) == 1 else {"items": live_crds}),
                encoding="utf-8",
            )
            (root / "calls").write_text("", encoding="utf-8")
            (root / "values").write_text("", encoding="utf-8")
            (root / "provider.yaml").write_text("provider: original\n", encoding="utf-8")
            (root / "render").write_text(verifier.yaml.safe_dump_all(documents), encoding="utf-8")
            completed = subprocess.run(
                ["bash", str(ROOT / "install-observability.sh")],
                env=dict(
                    os.environ,
                    PATH=f"{binaries}:{os.environ['PATH']}",
                    STUB_ROOT=str(root),
                    STUB_LIVE=live,
                    STUB_RELEASES=releases,
                    CLUSTER="cluster-a",
                    KUBECONFIG_PATH=str(root / "kubeconfig"),
                    OK_OBSERVABILITY_PATH=str(source),
                    OK_OBSERVABILITY_MODE="worktree",
                    OBSERVABILITY_COMPONENTS=component,
                    OBSERVABILITY_SECRET_SOURCE="file",
                    OBSERVABILITY_VALUES=str(root / "passwords.yaml"),
                    OBSERVABILITY_HELM_VALUES=str(root / "provider.yaml"),
                    OBSERVABILITY_ACCEPT_STORAGE_RESET=accepted,
                ),
                check=False,
                capture_output=True,
                text=True,
                timeout=60,
            )
            calls = [json.loads(line) for line in (root / "calls").read_text().splitlines()]
            writes = [
                call
                for call in calls
                if (call[0] == "kubectl" and "get" not in call)
                or (call[0] == "helm" and call[1] not in ("template", "dependency", "show", "list"))
            ]
            values = [json.loads(line) for line in (root / "values").read_text().splitlines()]
            return completed, writes, values

        for component in ("metrics", "standard"):
            for message, live, accepted, documents, expected in (
                ("an old installation", "old", "", render, "OBSERVABILITY_ACCEPT_STORAGE_RESET=cluster-a"),
                ("acceptance for another cluster", "old", "cluster-b", render, "OBSERVABILITY_ACCEPT_STORAGE_RESET=cluster-a"),
                ("an old revision, even when accepted", "old", "cluster-a", old_render, "does not set storage.disableMountSubPath"),
            ):
                completed, writes, values = install(component, live, accepted, documents)
                check(
                    completed.returncode != 0 and expected in completed.stderr and not writes,
                    f"{component} installer stops before any write for {message}",
                )
                check(
                    values[0][1:] == ["0o600", "provider: original\n"] and not Path(values[0][0]).exists(),
                    f"{component} installer checks a private copy of the provider values ({message})",
                )
            for message, live, accepted in (("a fresh cluster", "fresh", ""), ("an accepted reset", "old", "cluster-a")):
                _, writes, _ = install(component, live, accepted, render)
                check(
                    any("namespace" in call for call in writes),
                    f"{component} installer continues for {message}",
                )
            older = "older than this release"
            for message, chart_crds, live_crds, expected in (
                ("older CRDs", shipped, crds(podmonitors="0.76.0", prometheuses="0.76.0"), older),
                ("one older CRD", shipped, crds(podmonitors="0.93.0", prometheuses="0.100.0")[:1] + crds(prometheuses="0.92.9"), older),
                ("a missing CRD", shipped, shipped[:1], older),
                ("CRDs without a version", shipped, crds(podmonitors="", prometheuses=""), older),
                ("a chart without CRDs", [], shipped, "no Prometheus Operator CRDs"),
                ("a chart CRD without a version", crds(podmonitors="0.93.0", prometheuses=""), shipped, "no Prometheus Operator CRDs"),
            ):
                completed, writes, _ = install(component, "fresh", "", render, chart_crds, live_crds)
                check(
                    completed.returncode != 0 and expected in completed.stderr and not writes,
                    f"{component} installer stops before any write for {message}",
                )
            installed = '[{"name": "ok-observability-standard", "status": "deployed"}]'
            for message, live_crds, releases in (
                ("deleted CRDs of an existing release", "", installed),
                ("deleted CRDs of an existing release (empty list)", [], installed),
                ("an older CRD without a release", crds(podmonitors="0.76.0", prometheuses="0.76.0"), "[]"),
                ("a failed release lookup", "", "denied"),
                ("an unreadable release lookup", "", "{}"),
            ):
                completed, writes, _ = install(component, "fresh", "", render, live_crds=live_crds, releases=releases)
                check(
                    completed.returncode != 0 and not writes,
                    f"{component} installer stops before any write for {message}",
                )
            for message, live_crds in (("no CRDs yet", ""), ("no CRDs yet (empty list)", []), ("newer CRDs", crds(podmonitors="0.100.0", prometheuses="1.0.0"))):
                _, writes, _ = install(component, "fresh", "", render, live_crds=live_crds)
                check(any("namespace" in call for call in writes), f"{component} installer continues for {message}")


def make_recipe(name: str) -> str:
    lines = (ROOT / "Makefile").read_text(encoding="utf-8").splitlines()
    start = next(index for index, line in enumerate(lines) if line.startswith(name + ":"))
    body = []
    for line in lines[start + 1 :]:
        if line and not line.startswith(("\t", " ")):
            break
        body.append(line)
    return "\n".join(body)


def main() -> int:
    expect_rejected(
        lambda: verifier.render_guard([], values()),
        "no Prometheus",
        "render guard rejects missing Prometheus",
    )
    expect_rejected(
        lambda: verifier.render_guard(metrics_documents(), values(True)),
        "must be boolean false",
        "render guard rejects enabled Grafana structurally",
    )
    expect_rejected(
        lambda: verifier.render_guard([prometheus_document()], values()),
        "no Alertmanager",
        "render guard rejects missing Alertmanager",
    )
    forbidden = {
        "apiVersion": "apps/v1",
        "kind": "StatefulSet",
        "metadata": {"name": "search"},
        "spec": {
            "template": {
                "spec": {"containers": [{"name": "db", "image": "opensearch:2"}]}
            }
        },
    }
    expect_rejected(
        lambda: verifier.render_guard(metrics_documents(forbidden), values()),
        "forbidden metrics-only workload",
        "render guard rejects OpenSearch workload structurally",
    )
    credential_secret = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": "ok-observability-credentials"},
    }
    expect_rejected(
        lambda: verifier.render_guard(
            metrics_documents(credential_secret), values()
        ),
        "forbidden credential Secret",
        "render guard rejects the observability credential Secret",
    )
    credential_reference = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "metrics-consumer"},
        "spec": {
            "template": {
                "spec": {
                    "containers": [
                        {
                            "name": "consumer",
                            "image": "example.invalid/consumer",
                            "envFrom": [
                                {
                                    "secretRef": {
                                        "name": "ok-observability-credentials"
                                    }
                                }
                            ],
                        }
                    ]
                }
            }
        },
    }
    expect_rejected(
        lambda: verifier.render_guard(
            metrics_documents(credential_reference), values()
        ),
        "forbidden credential Secret",
        "render guard rejects a reference to the observability credential Secret",
    )
    verifier.render_guard(metrics_documents(), values())
    check(True, "render guard accepts metrics-and-alerting output")

    storage_tests()
    kubectl_syntax_test()
    installer_storage_tests()
    reference = (ROOT / "ok-observability.ref").read_text(encoding="utf-8")
    check(
        re.fullmatch(r"[0-9a-f]{40}\n", reference) is not None,
        "ok-observability.ref is one full commit SHA",
    )

    down_targets, _ = api_payload(DOWN_TARGET)
    expect_rejected(
        lambda: run_live_with([down_targets], [0, 0, 2]),
        "no active health=up target",
        "live verifier rejects a down zot target",
    )
    wrong_service = {
        **UP_TARGET,
        "discoveredLabels": {
            **UP_TARGET["discoveredLabels"],
            "__meta_kubernetes_service_name": "another-service",
        },
    }
    wrong_service_targets, _ = api_payload(wrong_service)
    expect_rejected(
        lambda: run_live_with([wrong_service_targets], [0, 0, 2]),
        "service=zot",
        "live verifier rejects another service in the zot namespace",
    )
    up_targets, empty_query = api_payload(UP_TARGET)
    expect_rejected(
        lambda: run_live_with(
            [up_targets, empty_query],
            [0, 0, 2],
        ),
        "no finite sample",
        "live verifier rejects an empty zot metric query",
    )
    sample = {
        "metric": {"__name__": "zot_requests_total", "instance": "zot:5000"},
        "value": [1786350000.0, "7"],
    }
    up_targets, real_query = api_payload(UP_TARGET, [sample])
    run_live_with([up_targets, real_query], [0, 0])
    check(True, "live verifier accepts an up zot target and real zot sample")

    standard_recipe = make_recipe("install-observability")
    metrics_recipe = make_recipe("install-observability-metrics")
    assignments = (
        "CLUSTER",
        "KUBECONFIG_PATH",
        "OK_OBSERVABILITY_PATH",
        "OK_OBSERVABILITY_REF",
        "OBSERVABILITY_VALUES",
        "OBSERVABILITY_HELM_VALUES",
        "OBSERVABILITY_ACCEPT_STORAGE_RESET",
        "OBSERVABILITY_SECRET_SOURCE",
        "OBSERVABILITY_SECRET_SOURCES",
        "VAULT_ADDR",
        "VAULT_TLS_SERVER_NAME",
        "VAULT_CA_SECRET",
        "KV_MOUNT",
        "KV_PATH",
        "VAULT_ROLE",
        "VSO_SERVICE_ACCOUNT",
        "REFRESH_AFTER",
        "CONTRACT_TEST_TIMEOUT",
        "CONTRACT_TEST_RECEIVER_CAPTURE_URL",
    )
    check(
        all(f"{name}=" in standard_recipe and f"{name}=" in metrics_recipe for name in assignments)
        and "OBSERVABILITY_COMPONENTS=metrics" in metrics_recipe,
        "metrics Make target preserves standard variable passing and selects metrics",
    )

    installer = (ROOT / "install-observability.sh").read_text(encoding="utf-8")
    check(
        'OBSERVABILITY_COMPONENTS="${OBSERVABILITY_COMPONENTS:-standard}"'
        in installer
        and "standard|metrics" in installer,
        "component enum defaults an unset value to standard",
    )
    check(
        'NAMESPACE="${OBSERVABILITY_NAMESPACE:-ok-observability}"' in installer
        and 'RELEASE="${OBSERVABILITY_RELEASE:-ok-observability-standard}"'
        in installer
        and "metrics mode requires OBSERVABILITY_NAMESPACE=ok-observability"
        in installer
        and "metrics mode requires OBSERVABILITY_RELEASE=ok-observability-standard"
        in installer,
        "metrics mode pins the standard namespace and release identity",
    )
    check(
        'metrics_values+=( -f "$OBSERVABILITY_HELM_VALUES" )' in installer
        and 'kubectl -n "$NAMESPACE" apply -f "$PROMETHEUS_RULES"' in installer
        and 'apply -f "${OK_OBSERVABILITY_PATH}/dashboards/"' in installer,
        "metrics layers Provider Values and rules while standard retains dashboards",
    )
    check(
        "[1/6]" in installer
        and "[2/6]" in installer
        and "[3/6]" in installer
        and "[4/6]" in installer
        and "[5/6]" in installer
        and "[6/6]" in installer
        and 'GATE="${OK_OBSERVABILITY_PATH}/tests/contract-test.sh"' in installer,
        "standard mode retains all six steps and the full contract gate",
    )

    with tempfile.NamedTemporaryFile() as kubeconfig:
        environment = dict(
            os.environ,
            CLUSTER="offline-test",
            KUBECONFIG_PATH=kubeconfig.name,
            OK_OBSERVABILITY_PATH=str(ROOT.parent / "ok-observability"),
            OK_OBSERVABILITY_MODE="worktree",
            OBSERVABILITY_COMPONENTS="invalid",
        )
        invalid_component = subprocess.run(
            ["bash", str(ROOT / "install-observability.sh")],
            env=environment,
            check=False,
            capture_output=True,
            text=True,
        )
    check(
        invalid_component.returncode == 2
        and "is not one of: standard metrics" in invalid_component.stdout,
        "component enum rejects an invalid value before any cluster access",
    )

    syntax = subprocess.run(
        ["bash", "-n", str(ROOT / "install-observability.sh")],
        check=False,
        capture_output=True,
        text=True,
    )
    check(syntax.returncode == 0, "installer has valid Bash syntax")
    ast.parse(VERIFIER.read_text(encoding="utf-8"), filename=str(VERIFIER))
    check(True, "metrics verifier has valid Python syntax")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
