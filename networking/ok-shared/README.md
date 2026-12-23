# Traefik scope on ok-shared

Only `make install-ingress CLUSTER=ok-shared` uses the digest-pinned Traefik
41.0.2 chart and these values. The installer requires `ingress`, `keycloak`,
`openkubes-console`, and `zot` to exist and refuses foreign or terminating
same-name RBAC objects before it writes. It also refuses if an `ok-ingress`
Ingress or a Traefik custom resource is outside the proposed watch list. It also manages the host ingress proxy;
use the scoped Helm release alone for a rehearsal that must not change that proxy.

Both Kubernetes providers watch only the four namespaces. Traefik still reads
Secrets in those namespaces, including the Console and Zot Secrets. It retains
cluster-wide discovery of Nodes, Namespaces, and IngressClasses; the last is
required for classed Ingresses. Do not turn on `rbac.namespaced` or set
`disableClusterScopeResources`. `allowCrossNamespace` still permits CRD references
among resources the controller watches. To add a namespace, review the access
being granted and update both provider lists, the namespace preflight, and the
Role and RoleBinding together.

Before the first rollout, record the current Helm revision and check the
complete existing values, CRD ownership, and routes with their dependencies.
Verify the target render preserves the Service and its NodePorts 30080/30443,
IngressClass, and application routes. In this chart the NodePort Service type
is `service.spec.type`. If upgrading from an older chart, update its CRDs in
place first in a separately approved step. Helm does not upgrade or roll back
CRDs for this release; never delete CRDs to downgrade the chart.

Helm orders the new RBAC before the Deployment update, but deletes old RBAC
that is no longer rendered **before** `--wait` verifies readiness. There is no
handoff guarantee that the old broad grant lasts until the new Pod is Ready.
The old Pod may fail to refresh routes after losing its cluster-wide list/watch
permissions; allow for an ingress interruption during rollout. Check the two
classed Console routes and all TLS passthrough routes before proceeding. On a
failed upgrade, inspect the release and use the recorded, approved Helm rollback
revision; that restores the old broad grant. Verify routes and credentials again,
and do not assume a chart rollback also restores the CRDs.

`make ok210-traefik-scope-test` needs Python, PyYAML and jq. Set
`OK210_TRAEFIK_CHART` to the pinned chart archive to also run the real offline
Helm render; without it the render test explicitly skips.
