#!/usr/bin/env bash
set -Eeuo pipefail

[[ $# == 1 && -s $1 ]] || { echo 'usage: install-traefik.sh KUBECONFIG' >&2; exit 2; }
kubeconfig=$1
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
version=41.0.2
sha256=71685966a482dfa2c2b39fedf7ae9b1391251314f87f4d05faa84e4848b8d3c2
namespaces=(ingress keycloak openkubes-console zot)
scoped_role=traefik-ingress-scope
release=traefik
namespace=ingress

k() { kubectl --kubeconfig "$kubeconfig" --request-timeout=15s "$@"; }
fail() { printf '%s\n' "$*" >&2; exit 1; }

for ns in "${namespaces[@]}"; do
    k get namespace "$ns" -o json | jq -se --arg ns "$ns" '
      length == 1 and (.[0] | .kind == "Namespace" and .metadata.name == $ns and
        .metadata.deletionTimestamp == null and .status.phase == "Active")' >/dev/null ||
        fail "Required namespace is not active: $ns"
done

# Review existing route consumers before narrowing the two providers' watches.
allowed_json=$(printf '%s\n' "${namespaces[@]}" | jq -Rsc 'split("\n")[:-1]')
check_consumers() {
    local resource=$1
    k get "$resource" -A -o json | jq -se --arg resource "$resource" --argjson allowed "$allowed_json" '
      length == 1 and (.[0].items | type == "array" and all(.[];
        (.metadata.namespace | type == "string" and length > 0) and
        (if $resource == "ingresses.networking.k8s.io" then
           (.spec.ingressClassName // "") as $class |
           $class != "ok-ingress" and ($class != "" or .metadata.annotations["kubernetes.io/ingress.class"] != "ok-ingress")
         else false end or (.metadata.namespace as $ns | $allowed | index($ns) != null))))' >/dev/null ||
        fail "Cannot narrow Traefik: unapproved namespace or unreadable inventory for $resource"
}
check_consumers ingresses.networking.k8s.io
crd_resources=$(k api-resources --api-group=traefik.io --namespaced --verbs=list -o name) ||
    fail 'Cannot discover namespaced traefik.io resources'
while IFS= read -r resource; do
    [[ -n $resource ]] || continue
    [[ $resource =~ ^[a-z][a-z0-9]*\.traefik\.io$ ]] || fail 'Unexpected traefik.io discovery output'
    check_consumers "$resource"
done <<< "$crd_resources"

check_owner() {
    local kind=$1 name=$2 output object_ns=${3:-}
    local -a opts=()
    [[ -z $object_ns ]] || opts=(-n "$object_ns")
    output=$(k "${opts[@]}" get "$kind" "$name" --ignore-not-found -o json) || fail "Cannot inspect $kind/$name"
    [[ -n $output ]] || return 0
    jq -se --arg release "$release" --arg namespace "$namespace" --arg name "$name" \
      --arg kind "$kind" --arg object_ns "$object_ns" '
      length == 1 and (.[0] | (.kind | ascii_downcase) == $kind and (.metadata |
        .name == $name and (.namespace // "") == $object_ns and .deletionTimestamp == null and
        (.ownerReferences // []) == [] and .labels["app.kubernetes.io/managed-by"] == "Helm" and
        .annotations["meta.helm.sh/release-name"] == $release and
        .annotations["meta.helm.sh/release-namespace"] == $namespace))' <<< "$output" >/dev/null ||
        fail "Refusing $kind/$name: not owned by $namespace/$release or pending deletion"
}

for kind in clusterrole clusterrolebinding; do
    check_owner "$kind" "$scoped_role"
    # Helm may delete the old broad grant when it is removed from the release.
    check_owner "$kind" traefik-ingress
done
for ns in "${namespaces[@]}"; do
    check_owner role "$scoped_role" "$ns"
    check_owner rolebinding "$scoped_role" "$ns"
done

umask 077
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
chart="$scratch/traefik-$version.tgz"
curl --fail --silent --show-error --location --proto '=https' --max-time 90 \
    --output "$chart" "https://traefik.github.io/charts/traefik/traefik-$version.tgz"
printf '%s  %s\n' "$sha256" "$chart" | sha256sum --check --status || fail 'Traefik chart checksum mismatch'

helm upgrade --install "$release" "$chart" --kubeconfig "$kubeconfig" --namespace "$namespace" \
    --values "$here/traefik-scope.yaml" --wait --timeout 5m \
    --set deployment.replicas=1 \
    --set service.spec.type=NodePort \
    --set ports.web.nodePort=30080 \
    --set ports.websecure.nodePort=30443 \
    --set ingressClass.enabled=true \
    --set ingressClass.name=ok-ingress \
    --set ingressClass.isDefaultClass=false \
    --set providers.kubernetesIngress.ingressClass=ok-ingress \
    --set providers.kubernetesCRD.allowCrossNamespace=true
