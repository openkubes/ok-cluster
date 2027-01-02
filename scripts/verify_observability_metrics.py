#!/usr/bin/env python3
"""Structural and live checks for the scoped observability metrics install."""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import yaml


FORBIDDEN_WORKLOAD_TOKENS = ("grafana", "opensearch")
WORKLOAD_KINDS = {"Deployment", "StatefulSet"}


class VerificationError(RuntimeError):
    """Raised when a metrics-only invariant is not satisfied."""


def scalar_strings(value: Any):
    if isinstance(value, dict):
        for key, child in value.items():
            yield str(key)
            yield from scalar_strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from scalar_strings(child)
    elif isinstance(value, str):
        yield value


def render_guard(
    documents: list[dict[str, Any]],
    values: dict[str, Any],
    forbidden_secret: str = "ok-observability-credentials",
) -> None:
    stack = values.get("kube-prometheus-stack")
    if not isinstance(stack, dict):
        raise VerificationError(
            "metrics values have no kube-prometheus-stack mapping"
        )
    grafana = stack.get("grafana")
    if not isinstance(grafana, dict) or grafana.get("enabled") is not False:
        raise VerificationError(
            "kube-prometheus-stack.grafana.enabled must be boolean false"
        )

    prometheus_objects = [
        document
        for document in documents
        if isinstance(document, dict) and document.get("kind") == "Prometheus"
    ]
    if not prometheus_objects:
        raise VerificationError("render contains no Prometheus custom resource")
    alertmanager_objects = [
        document
        for document in documents
        if isinstance(document, dict) and document.get("kind") == "Alertmanager"
    ]
    if not alertmanager_objects:
        raise VerificationError("render contains no Alertmanager custom resource")

    forbidden: list[str] = []
    for document in documents:
        if not isinstance(document, dict) or document.get("kind") not in WORKLOAD_KINDS:
            continue
        identity = " ".join(scalar_strings(document)).lower()
        matches = [token for token in FORBIDDEN_WORKLOAD_TOKENS if token in identity]
        if matches:
            name = document.get("metadata", {}).get("name", "<unnamed>")
            forbidden.append(
                f"{document.get('kind')}/{name} ({', '.join(matches)})"
            )
    if forbidden:
        raise VerificationError(
            "render contains forbidden metrics-only workload(s): "
            + ", ".join(forbidden)
        )

    secret_references: list[str] = []
    for document in documents:
        if not isinstance(document, dict):
            continue
        kind = str(document.get("kind", "<unknown>"))
        name = str(document.get("metadata", {}).get("name", "<unnamed>"))
        if forbidden_secret in scalar_strings(document):
            secret_references.append(f"{kind}/{name}")
    if secret_references:
        raise VerificationError(
            f"render creates or references forbidden credential Secret {forbidden_secret}: "
            + ", ".join(secret_references)
        )

    names = sorted(
        str(document.get("metadata", {}).get("name", "<unnamed>"))
        for document in prometheus_objects
    )
    alertmanager_names = sorted(
        str(document.get("metadata", {}).get("name", "<unnamed>"))
        for document in alertmanager_objects
    )
    print(
        "PASS metrics render: Prometheus="
        + ",".join(names)
        + "; Alertmanager="
        + ",".join(alertmanager_names)
        + "; Grafana disabled; no Grafana/OpenSearch Deployment or StatefulSet"
    )


MONITORING_RESOURCES = {
    "Prometheus": "prometheuses.monitoring.coreos.com",
    "Alertmanager": "alertmanagers.monitoring.coreos.com",
}


def used_claim_template(storage: dict[str, Any]) -> dict[str, Any] | None:
    """Return the claim template the operator uses. emptyDir and ephemeral, even {}, win over it."""
    if storage.get("emptyDir") is not None or storage.get("ephemeral") is not None:
        return None
    return storage.get("volumeClaimTemplate")


def subpath_mount(spec: dict[str, Any], volume: str) -> bool:
    """Whether any mount of the volume in a Pod template or custom resource spec uses a subPath."""
    mounts = list(spec.get("volumeMounts") or [])
    for field in ("initContainers", "containers"):
        for container in spec.get(field) or []:
            mounts.extend(container.get("volumeMounts") or [])
    return any(
        mount.get("name") == volume and (mount.get("subPath") or mount.get("subPathExpr"))
        for mount in mounts
    )


def monitoring_storage(documents: list[Any], namespace: str) -> list[tuple[str, str, str | None]]:
    """Return the rendered (kind, name, claim template) of each data volume, or refuse a subPath."""
    found = []
    for kind in MONITORING_RESOURCES:
        matches = [
            document
            for document in documents
            if isinstance(document, dict) and document.get("kind") == kind
        ]
        if len(matches) != 1:
            raise VerificationError(f"render has {len(matches)} {kind} objects, expected 1")
        metadata = matches[0].get("metadata") or {}
        name = str(metadata.get("name"))
        if metadata.get("namespace", namespace) != namespace:
            raise VerificationError(
                f"rendered {kind}/{name} is not in namespace {namespace}; remove namespaceOverride"
            )
        spec = matches[0].get("spec") or {}
        storage = spec.get("storage") or {}
        if storage.get("disableMountSubPath") is not True:
            raise VerificationError(
                f"rendered {kind}/{name} does not set storage.disableMountSubPath to true"
            )
        template = used_claim_template(storage)
        volume = ((template or {}).get("metadata") or {}).get("name") or f"{kind.lower()}-{name}-db"
        if subpath_mount(spec, volume):
            raise VerificationError(
                f"rendered {kind}/{name} mounts its data volume {volume} with a subPath; "
                "remove old initContainers from the provider values"
            )
        found.append((kind, name, volume if template else None))
    return found


def kubectl_read(arguments: list[str]) -> Any:
    """Return the JSON answer, or None when it is empty. A failed query is an error."""
    try:
        completed = subprocess.run(
            ["kubectl", "--request-timeout=15s", *arguments, "-o", "json"],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except subprocess.TimeoutExpired as error:
        raise VerificationError(f"kubectl {' '.join(arguments)} timed out") from error
    if completed.returncode:
        raise VerificationError(
            f"kubectl {' '.join(arguments)} failed: {completed.stderr.strip()}"
        )
    if not completed.stdout.strip():
        return None
    try:
        return json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise VerificationError(f"kubectl {' '.join(arguments)} returned invalid JSON") from error


def kubectl_items(resource: str, *scope: str) -> dict[tuple[str, str], dict[str, Any]]:
    """Return all objects of one kind in the scope by namespace and name."""
    answer = kubectl_read(["get", resource, *scope])
    items = answer.get("items") if isinstance(answer, dict) else None
    if not isinstance(items, list):
        raise VerificationError(f"kubectl returned no list of {resource}")
    try:
        return {
            (item["metadata"]["namespace"], item["metadata"]["name"]): item for item in items
        }
    except (KeyError, TypeError) as error:
        raise VerificationError(f"kubectl returned a malformed list of {resource}") from error


CRD_GROUP = ".monitoring.coreos.com"


def crd_version(definition: dict[str, Any]) -> tuple[int, ...]:
    """The Prometheus Operator version a CRD belongs to; () when it does not say."""
    annotations = (definition.get("metadata") or {}).get("annotations") or {}
    version = str(annotations.get("operator.prometheus.io/version", ""))
    return tuple(map(int, version.split("."))) if re.fullmatch(r"\d+\.\d+\.\d+", version) else ()


def crd_guard(documents: list[Any], release_exists: bool) -> None:
    """Refuse an upgrade over missing or older Prometheus Operator CRDs: Helm installs CRDs only with a new release."""
    shipped = {}
    for document in documents:
        if isinstance(document, dict) and document.get("kind") == "CustomResourceDefinition":
            name = document["metadata"]["name"]
            if name.endswith(CRD_GROUP):
                shipped[name] = crd_version(document)
    if not shipped or not all(shipped.values()):
        raise VerificationError("the chart has no Prometheus Operator CRDs with a version")
    answer = kubectl_read(["get", "customresourcedefinitions", *sorted(shipped), "--ignore-not-found"])
    items = [] if answer is None else answer.get("items", [answer])
    if not items and not release_exists:
        return  # A new installation: Helm installs them.
    live = {item["metadata"]["name"]: crd_version(item) for item in items}
    behind = sorted(name for name, version in shipped.items() if live.get(name, ()) < version)
    if behind:
        raise VerificationError(
            f"{len(behind)} Prometheus Operator CRDs are missing or older than this release: {', '.join(behind)}. "
            "Helm does not update them. Follow \"Upgrading Prometheus\" in "
            "docs/observability-storage-upgrade.md, then run the installer again"
        )


def storage_guard(
    documents: list[Any], release: str, namespace: str, cluster: str, accepted_cluster: str
) -> None:
    """Refuse an install that would hide the data of an existing Prometheus or Alertmanager."""
    rendered = monitoring_storage(documents, namespace)
    claims = kubectl_items("persistentvolumeclaims", "-n", namespace)
    workloads = kubectl_items("statefulsets.apps", "-n", namespace)
    at_risk = []
    for kind, name, claim_template in rendered:
        resource = MONITORING_RESOURCES[kind]
        live = {}
        if kubectl_read(["get", "customresourcedefinitions", resource, "--ignore-not-found"]):
            # In all namespaces: an earlier install can have used namespaceOverride.
            live = kubectl_items(resource, "--all-namespaces")
        current = live.pop((namespace, name), None)
        current_claim = None
        for (other_namespace, other), item in live.items():
            annotations = item["metadata"].get("annotations") or {}
            if (
                annotations.get("meta.helm.sh/release-name") == release
                and annotations.get("meta.helm.sh/release-namespace") == namespace
            ):
                at_risk.append(f"this install removes {kind}/{other} in namespace {other_namespace}")
        if current is not None:
            storage = (current.get("spec") or {}).get("storage") or {}
            current_claim = used_claim_template(storage)
            if storage.get("disableMountSubPath") is not True:
                at_risk.append(f"{kind}/{name} mounts its volume with a subPath")
        # The operator names the StatefulSets and their claims after the custom resource.
        owned = re.compile(rf"{kind.lower()}-{re.escape(name)}(?:-shard-\d+)?")
        running = {key: item for (_, key), item in workloads.items() if owned.fullmatch(key)}
        for key, item in running.items():
            status = item.get("status") or {}
            if (
                status.get("observedGeneration", 0) < item["metadata"].get("generation", 1)
                or status.get("currentRevision") != status.get("updateRevision")
            ):
                at_risk.append(
                    f"rollout of StatefulSet/{key} is not finished; "
                    "wait for it, or accept if it is stuck"
                )
            spec = item.get("spec") or {}
            pod = (spec.get("template") or {}).get("spec") or {}
            for template in spec.get("volumeClaimTemplates") or []:
                volume = template["metadata"]["name"]
                if subpath_mount(pod, volume):
                    at_risk.append(f"StatefulSet/{key} mounts {volume} with a subPath")
                if volume != claim_template:
                    at_risk.append(f"this install stops using volume {volume} of StatefulSet/{key}")
        if running and current_claim is not None:
            continue
        claim = re.compile(rf".+-{owned.pattern}-\d+")
        at_risk.extend(
            f"PVC {claim_name} is not used by a running {kind}/{name}"
            for _, claim_name in claims
            if claim.fullmatch(claim_name)
        )
    if not at_risk:
        print("PASS monitoring storage: whole-volume mounts, no existing data is hidden")
        return
    if accepted_cluster != cluster:
        raise VerificationError(
            "; ".join(at_risk)
            + ". After this install, Prometheus can start without its old metrics and Alertmanager "
            "without its silences and notification log; old files are not moved. "
            "Read 'Upgrading monitoring storage' in README.md first. To accept the loss, set "
            f"OBSERVABILITY_ACCEPT_STORAGE_RESET={cluster}"
        )
    print(f"ACCEPTED monitoring data reset on {cluster}: " + "; ".join(at_risk))


def kubectl_json(arguments: list[str]) -> dict[str, Any]:
    completed = subprocess.run(
        ["kubectl", *arguments],
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode:
        detail = completed.stderr.strip() or completed.stdout.strip()
        raise VerificationError(f"kubectl {' '.join(arguments)} failed: {detail}")
    try:
        value = json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise VerificationError("kubectl returned invalid JSON for Prometheus Service") from error
    if not isinstance(value, dict):
        raise VerificationError("kubectl returned a non-object for Prometheus Service")
    return value


def available_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def api_json(base_url: str, path: str, parameters: dict[str, str] | None = None):
    query = "" if not parameters else "?" + urllib.parse.urlencode(parameters)
    with urllib.request.urlopen(base_url + path + query, timeout=3) as response:
        payload = json.load(response)
    if not isinstance(payload, dict) or payload.get("status") != "success":
        raise VerificationError(f"Prometheus API did not return success for {path}")
    return payload


def target_namespace(target: dict[str, Any]) -> str | None:
    labels = target.get("labels") or {}
    discovered = target.get("discoveredLabels") or {}
    return labels.get("namespace") or discovered.get("__meta_kubernetes_namespace")


def target_service(target: dict[str, Any]) -> str | None:
    discovered = target.get("discoveredLabels") or {}
    return discovered.get("__meta_kubernetes_service_name")


def target_discriminator(target: dict[str, Any]) -> str:
    labels = target.get("labels") or {}
    fields = {
        "job": labels.get("job"),
        "instance": labels.get("instance"),
        "scrapePool": target.get("scrapePool"),
        "scrapeUrl": target.get("scrapeUrl"),
    }
    return " ".join(f"{key}={value}" for key, value in fields.items() if value)


def first_real_sample(results: list[dict[str, Any]], metric_pattern: re.Pattern[str]):
    for result in results:
        metric = result.get("metric") or {}
        metric_name = metric.get("__name__")
        value = result.get("value")
        if not isinstance(metric_name, str) or not metric_pattern.fullmatch(metric_name):
            continue
        if not isinstance(value, list) or len(value) != 2:
            continue
        try:
            numeric_value = float(value[1])
        except (TypeError, ValueError):
            continue
        if math.isfinite(numeric_value):
            return metric_name, str(value[1]), metric
    return None


def live_check(
    namespace: str,
    service: str,
    target_ns: str,
    target_svc: str,
    metric_regex: str,
    timeout: int,
) -> None:
    service_object = kubectl_json(
        ["-n", namespace, "get", "service", service, "-o", "json"]
    )
    ports = service_object.get("spec", {}).get("ports") or []
    if not any(
        port.get("port") == 9090 or port.get("name") in {"http-web", "web"}
        for port in ports
        if isinstance(port, dict)
    ):
        raise VerificationError(
            f"Service/{service} exposes no structurally identifiable Prometheus port"
        )

    local_port = available_port()
    process = subprocess.Popen(
        [
            "kubectl",
            "-n",
            namespace,
            "port-forward",
            f"service/{service}",
            f"{local_port}:9090",
            "--address=127.0.0.1",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    base_url = f"http://127.0.0.1:{local_port}"
    deadline = time.monotonic() + timeout
    selected_target = None
    sample = None
    query = f'{{__name__=~"{metric_regex}"}}'
    pattern = re.compile(metric_regex)
    last_error = "Prometheus API did not become ready"
    try:
        while time.monotonic() < deadline:
            if process.poll() is not None:
                stdout, stderr = process.communicate()
                detail = stderr.strip() or stdout.strip()
                raise VerificationError(f"Prometheus port-forward stopped: {detail}")
            try:
                payload = api_json(base_url, "/api/v1/targets", {"state": "active"})
                targets = payload.get("data", {}).get("activeTargets") or []
                selected_target = next(
                    (
                        target
                        for target in targets
                        if isinstance(target, dict)
                        and target.get("health") == "up"
                        and target_namespace(target) == target_ns
                        and target_service(target) == target_svc
                    ),
                    None,
                )
                if selected_target is None:
                    last_error = (
                        "no active health=up target discovered for "
                        f"namespace={target_ns} service={target_svc}"
                    )
                else:
                    payload = api_json(base_url, "/api/v1/query", {"query": query})
                    result_type = payload.get("data", {}).get("resultType")
                    results = payload.get("data", {}).get("result") or []
                    if result_type != "vector":
                        last_error = f"zot metric query returned resultType={result_type!r}"
                    else:
                        sample = first_real_sample(results, pattern)
                        if sample is not None:
                            break
                        last_error = "zot metric query returned no finite sample"
            except (OSError, urllib.error.URLError, json.JSONDecodeError, VerificationError) as error:
                last_error = str(error)
            time.sleep(2)
        if selected_target is None or sample is None:
            raise VerificationError(last_error)

        metric_name, metric_value, metric_labels = sample
        label_discriminator = ",".join(
            f"{key}={value}"
            for key, value in sorted(metric_labels.items())
            if key != "__name__"
        )
        print(
            f"PASS target namespace={target_ns} service={target_svc} health=up "
            f"{target_discriminator(selected_target)}"
        )
        print(
            f"PASS sample metric={metric_name} value={metric_value} "
            f"labels={label_discriminator or '<none>'}"
        )
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    subcommands = result.add_subparsers(dest="command", required=True)
    render = subcommands.add_parser("render-guard")
    render.add_argument("--values", type=Path, required=True)
    render.add_argument(
        "--forbidden-secret", default="ok-observability-credentials"
    )
    storage = subcommands.add_parser("storage-guard")
    storage.add_argument("--release", required=True)
    storage.add_argument("--namespace", required=True)
    storage.add_argument("--cluster", required=True)
    storage.add_argument("--accepted-cluster", default="")
    crds = subcommands.add_parser("crd-guard")
    crds.add_argument("--releases", required=True, help="JSON output of `helm list` for this release")
    live = subcommands.add_parser("live")
    live.add_argument("--namespace", default="ok-observability")
    live.add_argument("--service", default="ok-observability-prometheus")
    live.add_argument("--target-namespace", default="zot")
    live.add_argument("--target-service", default="zot")
    live.add_argument("--metric-regex", default=r"zot_.+")
    live.add_argument("--timeout", type=int, default=180)
    return result


def main() -> int:
    arguments = parser().parse_args()
    try:
        if arguments.command == "render-guard":
            with arguments.values.open(encoding="utf-8") as stream:
                values = yaml.safe_load(stream) or {}
            if not isinstance(values, dict):
                raise VerificationError("metrics values document is not a mapping")
            documents = [
                document
                for document in yaml.safe_load_all(sys.stdin)
                if document is not None
            ]
            render_guard(documents, values, arguments.forbidden_secret)
        elif arguments.command == "crd-guard":
            # Plain strings: the schemas hold values like `=` that the safe loader rejects. The C parser is much faster.
            releases = json.loads(arguments.releases)
            if not isinstance(releases, list):
                raise VerificationError("helm returned no list of releases")
            documents = list(yaml.load_all(sys.stdin, Loader=getattr(yaml, "CBaseLoader", yaml.BaseLoader)))
            crd_guard(documents, bool(releases))
        elif arguments.command == "storage-guard":
            storage_guard(
                list(yaml.safe_load_all(sys.stdin)),
                arguments.release,
                arguments.namespace,
                arguments.cluster,
                arguments.accepted_cluster,
            )
        else:
            live_check(
                arguments.namespace,
                arguments.service,
                arguments.target_namespace,
                arguments.target_service,
                arguments.metric_regex,
                arguments.timeout,
            )
    except (OSError, json.JSONDecodeError, yaml.YAMLError, VerificationError) as error:
        print(f"FAIL {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
