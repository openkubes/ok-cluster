# Upgrading monitoring storage

Moved from the root README. The installers and `scripts/verify_observability_metrics.py` refer to this procedure by its title.

Newer `ok-observability` revisions mount the whole volume for Prometheus and Alertmanager; older ones mounted a subdirectory.
`make install-observability` and `make install-observability-metrics` stop before they change anything if existing data would no longer
be used: a mount still uses a subdirectory, a volume or resource of this release would be renamed or removed, or volumes exist without
their running StatefulSet.

What happens when you accept the change:

- Prometheus starts without its old metrics. Alertmanager loses its silences and notification log, so silenced alerts fire again.
- Old files are not moved. They can remain in `prometheus-db/` and `alertmanager-db/` on the volumes, where retention does not remove them.
  On Talos they may exist only in the running kubelet's own filesystem and disappear with the old Pod.

The check needs these read permissions: `get` on `customresourcedefinitions` (cluster-wide), `list` on `prometheuses`
and `alertmanagers` in all namespaces, and `list` on `persistentvolumeclaims` and `statefulsets` in the monitoring namespace. It stops if one of
them is missing, and also while a monitoring StatefulSet is still rolling out: wait for the rollout, or accept if it is stuck and this install repairs it. It does not cover reducing the number of shards or replicas, which can delete volumes if the retention policy is `whenScaled: Delete`.

Steps:

1. Look at the current volumes and their contents. This only reads:

   ```bash
   kubectl -n ok-observability get persistentvolumeclaims
   kubectl -n ok-observability exec prometheus-ok-observability-prometheus-0 -c prometheus -- ls -la /prometheus
   kubectl -n ok-observability exec alertmanager-ok-observability-alertmanager-0 -c alertmanager -- ls -la /alertmanager
   ```

2. Export the silences and the metrics you need, and check that you can read the exports.
3. Remove old `initContainers` lists that use `subPath` from your provider values. The installer refuses a render that still has them. If
   you set your own `collectors` list for kube-state-metrics, leave out `secrets`.
4. Run the installer that the cluster already uses, with your complete provider values; values of the installed release are not reused.
   For metrics and alerting only:

   ```bash
   make install-observability-metrics CLUSTER=<cluster> OBSERVABILITY_HELM_VALUES=<provider-values.yaml> OBSERVABILITY_ACCEPT_STORAGE_RESET=<cluster>
   ```

   For the full stack, use `make install-observability` with the same variables and your usual `OBSERVABILITY_SECRET_SOURCE` settings.
   Later runs do not need `OBSERVABILITY_ACCEPT_STORAGE_RESET`.
5. Check that new samples arrive. The commands from step 1 now show the volume root, including any old `prometheus-db` or `alertmanager-db`.
   Delete such a directory only after you have restored your export somewhere else and read data from it.

The certificate alerts need the cert-manager ServiceMonitor from the `openkubes` repository
(`platform/networking/cert-manager/servicemonitor.yaml`). Without it, clusters that run cert-manager report `CertManagerMetricsAbsent`.

## Upgrading Prometheus

Helm does not update CRDs that already exist. Both installers compare the Prometheus Operator CRDs on the cluster with the
pinned `ok-observability` revision and stop before they change anything if one is missing or older. Only a new installation,
without a Helm release and without these CRDs, continues. The check compares the version annotation, not the schemas.

Follow the upgrade steps in `implementations/prometheus/README.md` of that revision: back up, update the CRDs, then run the
installer. If another team or tool manages the CRDs, let its owner update them.

## Scoped Prometheus Operator access on ok-shared

The installer applies this scope only to the metrics component with `CLUSTER=ok-shared`.
It limits the operator's Secret, ConfigMap and StatefulSet access to `ok-observability`,
plus `get` on the `zot-server-tls` and `zot-machine-identities` Secrets in `zot`.
A standard install or a plain Helm upgrade restores broad access.

Before the first scoped install, set `provider_values` to the complete current
provider values file and `chart` to `implementations/prometheus` at the
`ok-observability` revision in `ok-observability.ref`. Leave the operator's
`namespaces` and `denyNamespaces` unset, and record the deployed Helm revision for
rollback. Render the scoped release from the repository root:

```bash
helm template ok-observability-standard "$chart" -n ok-observability --is-upgrade --no-hooks \
  -f "$chart/values.yaml" -f "$provider_values" \
  -f observability/ok-shared/prometheus-operator-scope.yaml \
  --post-renderer observability/ok-shared/operator-rbac
```

Compare it with `helm get manifest ok-observability-standard -n ok-observability` on the
approved ok-shared context. Remove the Secret documents from both outputs first. This
compares stored Helm manifests, not live resources or hooks; check those separately.

For an unchanged chart revision, stop if the render changes anything beyond the four operator scope arguments, the
Prometheus memory limit (2 GiB, set in the same file) and the expected operator RBAC,
or if live resources differ from the recorded release. When the same step also upgrades
the chart, compare the difference with the reviewed changes of that chart upgrade
instead, and follow "Upgrading Prometheus" above. Install only after these checks
pass and the rollout is approved:

```bash
make install-observability-metrics CLUSTER=ok-shared OBSERVABILITY_HELM_VALUES="$provider_values"
```

ServiceMonitors, PodMonitors, Probes and ScrapeConfigs outside `ok-observability`
cannot use a local Secret or ConfigMap that they reference, except the two zot Secrets
above. The operator ignores Prometheus, Alertmanager, ThanosRuler and
AlertmanagerConfig resources in other namespaces.

### Rotate zot scrape credentials

Annotate the ServiceMonitor only after the zot Secrets are updated **and** zot
serves the new credentials. Zot reads `htpasswd` at startup, so wait for zot to
restart and serve the new credentials. The operator does not watch those Secrets.
Do not print or copy Secret values.

Run this in Bash with `kubectl` and `jq`. Enter the approved ok-shared Kubernetes
context when prompted. The check waits up to five minutes for a successful zot
scrape whose sample timestamp is after the cutover. An older sample can still
appear in an instant query.

```bash
(
  set -Eeuo pipefail
  read -r -p 'Approved ok-shared Kubernetes context: ' context
  [[ -n "$context" ]]
  kube=(kubectl --context "$context")
  proxy='/api/v1/namespaces/ok-observability/services/http:ok-observability-prometheus:http-web/proxy/api/v1/query'
  target='up{job="zot",namespace="zot",service="zot",endpoint="zot"}'

  cutoff=$("${kube[@]}" --request-timeout=15s get --raw "${proxy}?query=time%28%29" |
    jq -ser 'select(length == 1) | .[0] | select(.status == "success" and .data.resultType == "scalar")
      | .data.result[1] | select(test("^[0-9]+([.][0-9]+)?$"))')
  "${kube[@]}" --request-timeout=15s -n zot annotate servicemonitor zot \
    "openkubes.io/credentials-refreshed=$cutoff" --overwrite

  deadline=$((SECONDS + 300))
  query=$(jq -rn --arg q "(timestamp($target) > $cutoff) and ($target == 1)" '$q | @uri')
  while :; do
    remaining=$((deadline - SECONDS))
    (( remaining > 0 )) || break
    request_timeout=$((remaining < 10 ? remaining : 10))
    if "${kube[@]}" --request-timeout="${request_timeout}s" get --raw "${proxy}?query=$query" |
      jq -se 'length == 1 and (.[0] | .status == "success" and .data.resultType == "vector"
        and (.data.result | type == "array" and length > 0))' >/dev/null; then
      echo 'Fresh successful zot scrape found.'
      exit 0
    fi
    remaining=$((deadline - SECONDS))
    if (( remaining <= 0 )); then
      break
    fi
    sleep "$((remaining < 5 ? remaining : 5))"
  done

  echo 'No fresh successful zot scrape within five minutes.' >&2
  exit 1
)
```

If the sample stays old or the scrape fails, check the credentials, the CA,
and the Prometheus Operator logs. Do not widen RBAC.

