# OpenKubes

**One Engine. One CLI. Any Infrastructure.**

OpenKubes brings a consistent Kubernetes lifecycle to cloud, bare metal, virtual
machines, and on-premises environments. Use `ok` and a declarative inventory to
provision, upgrade, and tear down protected clusters on your own hosts (BYOH).

[Latest release](https://github.com/openkubes/ok-cluster/releases/latest) ·
[Report an issue](https://github.com/openkubes/ok-cluster/issues)

## Getting started

```bash
brew tap openkubes/tap
brew update
brew trust openkubes/tap  # Homebrew 7+
brew install openkubes/tap/ok
ok version
```

The `ok` CLI supports macOS and Linux on arm64 and amd64. The separately signed
BYOH runtime supports macOS arm64 and Linux arm64 and amd64. Workload nodes are
prepared Linux hosts.

For direct downloads, see the [v1.2.0 release](https://github.com/openkubes/ok-cluster/releases/tag/v1.2.0),
[SHA-256 checksums](https://github.com/openkubes/ok-cluster/releases/download/v1.2.0/SHA256SUMS),
and [build attestation](https://github.com/openkubes/ok-cluster/attestations/84232700).

## Quickstart – Bring Your Own Hosts (BYOH)

For the [v1.2.3 Quickstart and Trainer lesson](examples/byoh-quickstart/README.md),
use `make discover`, `make ready`, the generated `ok init` command and `ok up`.
The example defaults to three control planes, one worker and dedicated management.

### Manual single-control-plane installation

**Prepare three clean Ubuntu 24.04 amd64 machines** on a private IPv4 network:
one dedicated Kind management host, one workload control plane, and one worker.
Use an operator platform with signed runtime support, OpenSSH and `jq`. Set up
noninteractive root SSH to all three machines and obtain each ED25519 SHA-256
host fingerprint independently. Verify DNS, time sync, registry and package
access, and node-to-node routing. Allow TCP 6443 to both planned API addresses
from the operator, management host, and workload hosts. Use Pod and
Service ranges that do not overlap each other or the host network.

The signed runtime requires a CLI path other users cannot modify. If it
rejects a shared Homebrew prefix, use the release's `install-ok.sh` with
`--archive`, `--sha256`, and `--link`, then put `$HOME/.local/bin` first on `PATH`.

**Declare the workload.** Save this as `hosts.yaml`. Substitute the actual Linux
hostnames, private IPv4 addresses and fingerprints. The single control plane
owns the workload API address. Keep the management host outside the inventory.

```yaml
hosts:
  first-cp:
    private_ip: 192.0.2.21
    ssh_fingerprint: "SHA256:<verified fingerprint>"
  first-worker:
    private_ip: 192.0.2.22
    ssh_fingerprint: "SHA256:<verified fingerprint>"
workloads:
  first:
    first-cp: control-plane
    first-worker: worker
listeners:
  first:
    - {host: 192.0.2.21, port: 6443}
```

**Initialize and deploy.** In the `ok init` wizard, enter `first` as the cluster
name and supply the management host's API bind IPv4, SSH address and fingerprint.
The wizard verifies the signed runtime and saves the named context without a
lifecycle approval. Kubernetes API audit logs stay on the audited hosts by default.

```bash
ok init --context first-lab --inventory hosts.yaml
ok up
ok status --cluster first
ok kubeconfig --cluster first --output first.kubeconfig
kubectl --kubeconfig first.kubeconfig get nodes
```

`ok up` provisions management and the protected v1.36.6 workload. In Production
Mode, review the plan and type `ok` once. `ok status --cluster first` checks the
workload, and `ok status --cluster management` checks management. Status and
kubeconfig export require no approval. Keep the exported credentials private
and use a new output path. The last line requires `kubectl`.

**Resume or retire.** In the same context, use `ok recover` for a supported
interrupted install or teardown. Review and approve any continuation plan it
presents. This resumes recorded work. Backup restoration and disaster recovery
are outside v1.2.0 scope. When finished, `ok down` tears down this single workload
and its owned management cluster. Review the data-loss warning and type `ok` once.

**Protected upgrade uses a separate topology.** For the qualified path, start
with three control planes, one worker, and a preconfigured TCP API frontend
for those control planes. On that v1.36.6 installation, select its context and
replace `ha-first` with its workload name:

```bash
ok upgrade run --cluster ha-first --kubernetes-version v1.36.7
ok upgrade verify --cluster ha-first
```

Approve the upgrade plan once with `ok`. The runtime checks each host, verifies
the upgrade, and closes temporary grants. The verification command is read-only.

[Inventory and Day-0 prerequisites](https://github.com/openkubes/ok-lab/blob/291b9998d3f037bb148a3497f9c37a048c145316/docs/day0-deployment.md) ·
[v1.2.0 lifecycle scope](https://github.com/openkubes/ok-cluster/releases/tag/v1.2.0)

## Key capabilities

- **Declarative BYOH lifecycle.** Provision, check, and tear down clusters using
  named contexts and host inventories.
- **Protected in-place upgrades.** Upgrade Kubernetes with No-Replacement Guard,
  TLS identity verification, and per-host and quorum checks. v1.2.0 qualified
  v1.36.6 to v1.36.7 on three control-plane nodes and one worker.
- **Guarded, auditable operations.** Review one bound plan per Production Mode
  lifecycle operation or authorize it explicitly with `--yes`. Temporary
  upgrade grants are revoked after verification and cleanup.
- **Multicluster isolation.** Independent teardown and isolation were demonstrated.
  Fresh unattended multicluster provisioning through the public CLI remains unqualified.

`ok preview` is experimental and limited to local authoring. Protected Cluster
Move, general snapshot restore, rollback, and disaster recovery are outside
v1.2.0 scope. See the [release notes](https://github.com/openkubes/ok-cluster/releases/tag/v1.2.0).

## OpenKubes ecosystem

| Product | CLI | Purpose |
| --- | --- | --- |
| OpenKubes | `ok` | Kubernetes lifecycle management |
| [OK Fleet](https://github.com/openkubes/ok-fleet) | `ok2` | Multicluster visibility and operations |

Both CLIs are available through the [OpenKubes Homebrew tap](https://github.com/openkubes/homebrew-tap).

## Upgrading monitoring storage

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

### Scoped Prometheus Operator access on ok-shared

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

Stop if the render changes anything beyond the four operator scope arguments and the
expected operator RBAC, or if live resources differ from the recorded release. Install
only after these checks pass and the rollout is approved:

```bash
make install-observability-metrics CLUSTER=ok-shared OBSERVABILITY_HELM_VALUES="$provider_values"
```

ServiceMonitors, PodMonitors, Probes and ScrapeConfigs outside `ok-observability`
cannot use a local Secret or ConfigMap that they reference, except the two zot Secrets
above. The operator ignores Prometheus, Alertmanager, ThanosRuler and
AlertmanagerConfig resources in other namespaces.

#### Rotate zot scrape credentials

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

## Documentation and resources

- [OpenKubes website](https://openkubes.org/)
- [Getting started](https://openkubes.org/getting-started/)
- [Historical README and diagrams](https://github.com/openkubes/ok-cluster/blob/6b335bcab7badc040aa0c7ee6108be9d1ebe594b/README.md)

## License

[Apache License 2.0](LICENSE)
