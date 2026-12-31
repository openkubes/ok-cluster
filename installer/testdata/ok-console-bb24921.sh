#!/bin/sh
# OpenKubes Console on a local kind cluster, installed with the official Helm chart.
#
#   curl -fsSL https://get.openkubes.ai/ok-console | sh
#   curl -fsSL https://get.openkubes.ai/ok-console | sh -s -- --version 1.4.1
#
# Inspect first, then run:
#   curl -fsSLo ok-console.sh https://get.openkubes.ai/ok-console && less ok-console.sh && sh ok-console.sh
#
# For trying the Console locally. It creates (or reuses) the kind cluster
# "ok-console" with its own kubeconfig, so your other clusters and your current
# kubectl context stay untouched, and runs the same Helm command as the chart
# README:
#   helm install ok-console oci://ghcr.io/openkubes/charts/ok-console ...
# For an existing cluster, use that Helm command directly. It never upgrades an
# existing installation: an upgrade needs the steps in the release notes
# ("Before you upgrade"). Errors end this script only, never the calling shell.

set -u

DEFAULT_VERSION=1.4.1
CHART=oci://ghcr.io/openkubes/charts/ok-console
RELEASE=ok-console
NAMESPACE=openkubes

stop() { printf 'ok-console installer: STOP: %s\n' "$*" >&2; exit 1; }
say() { printf 'ok-console installer: %s\n' "$*"; }

usage() {
  cat <<'EOF'
Usage: sh ok-console.sh [--version X.Y.Z] [--cluster NAME]

  --version X.Y.Z  Console chart version (default: the newest tested release)
  --cluster NAME   kind cluster name (default: ok-console)

Remove everything again with: kind delete cluster --name <NAME>
EOF
}

main() {
  version="" cluster=ok-console
  while [ $# -gt 0 ]; do
    case "$1" in
      --version) [ $# -ge 2 ] || stop "--version needs a value such as 1.4.1"; version=$2; shift 2 ;;
      --version=*) version=${1#*=}; shift ;;
      --cluster) [ $# -ge 2 ] || stop "--cluster needs a name"; cluster=$2; shift 2 ;;
      --cluster=*) cluster=${1#*=}; shift ;;
      -h|--help) usage; exit 0 ;;
      *) usage >&2; stop "unknown argument: $1" ;;
    esac
  done
  version=${version:-${OK_CONSOLE_VERSION:-$DEFAULT_VERSION}}
  case "$version" in [0-9]*.[0-9]*.[0-9]*) ;; *) stop "version must look like 1.4.1, not '$version'" ;; esac
  case "$version" in *[!0-9A-Za-z.-]*) stop "unsupported characters in version '$version'" ;; esac
  [ "$version" != 1.4.0 ] || stop "Console 1.4.0 was not a completed release (unsigned image, no chart). Use 1.4.1 or later."
  case "$cluster" in [a-z]*) ;; *) stop "cluster name must start with a lowercase letter" ;; esac
  case "$cluster" in *[!a-z0-9-]*) stop "cluster name may contain only lowercase letters, digits and hyphens" ;; esac

  for tool in docker kind helm kubectl; do
    command -v "$tool" >/dev/null 2>&1 && continue
    case "$tool" in
      docker) stop "Docker is required. Install Docker Desktop or Docker Engine, then run this again." ;;
      kind) stop "kind is required: https://kind.sigs.k8s.io/docs/user/quick-start/#installation (macOS: brew install kind)." ;;
      helm) stop "Helm is required: https://helm.sh/docs/intro/install/ (macOS: brew install helm)." ;;
      kubectl) stop "kubectl is required: https://kubernetes.io/docs/tasks/tools/ (macOS: brew install kubectl)." ;;
    esac
  done
  docker info >/dev/null 2>&1 || stop "the Docker daemon is not reachable. Start Docker (or check your docker group membership), then run this again."

  config=$HOME/.kube/$cluster
  mkdir -p "$HOME/.kube" || stop "cannot create $HOME/.kube"
  if kind get clusters 2>/dev/null | grep -qx "$cluster"; then
    say "Using the existing kind cluster $cluster"
    kind export kubeconfig --name "$cluster" --kubeconfig "$config" >/dev/null 2>&1 || stop "cannot export the kubeconfig of kind cluster $cluster"
  else
    say "Creating the kind cluster $cluster (takes about a minute)"
    kind create cluster --name "$cluster" --kubeconfig "$config" --wait 120s || stop "kind could not create the cluster $cluster. See the message above."
  fi
  chmod 600 "$config" 2>/dev/null || true
  k() { kubectl --kubeconfig "$config" "$@"; }

  k get storageclass 2>/dev/null | grep -q '(default)' ||
    stop "the cluster has no default StorageClass, which the bundled PostgreSQL needs. Check: kubectl --kubeconfig $config get storageclass"

  # An existing installation is never changed: same version = nothing to do; anything else stops.
  existing=$(helm list --kubeconfig "$config" -n "$NAMESPACE" --filter "^$RELEASE\$" -o json 2>/dev/null) ||
    stop "cannot list Helm releases. Check: helm --kubeconfig $config -n $NAMESPACE list"
  installed=$(printf '%s' "$existing" | sed -n 's/.*"chart":"ok-console-\([^"]*\)".*/\1/p')
  status=$(printf '%s' "$existing" | sed -n 's/.*"status":"\([^"]*\)".*/\1/p')
  if [ -n "$installed" ]; then
    [ "$status" = deployed ] ||
      stop "the Helm release $RELEASE (Console $installed) is '$status', not deployed. This installer does not repair it. Check: helm --kubeconfig $config -n $NAMESPACE status $RELEASE. To start over (deletes the Console data): kind delete cluster --name $cluster"
    [ "$installed" = "$version" ] ||
      stop "OpenKubes Console $installed is already installed in the kind cluster $cluster. This installer never upgrades an existing installation, so nothing was changed.
  To upgrade to $version, follow \"Before you upgrade\" in the release notes (https://github.com/openkubes/ok-console/releases/tag/console-v$version), then run helm upgrade yourself.
  To keep using Console $installed: curl -fsSL https://get.openkubes.ai/ok-console | sh -s -- --version $installed
  To start over with $version instead (deletes the Console data): kind delete cluster --name $cluster, then run this again."
    say "OpenKubes Console $installed is already installed; nothing changed"
  else
    say "Installing OpenKubes Console $version with Helm (takes a few minutes)"
    helm install "$RELEASE" "$CHART" --version "$version" \
      --namespace "$NAMESPACE" --create-namespace --wait --timeout 10m --kubeconfig "$config" >/dev/null ||
      stop "helm could not install the Console. Check: kubectl --kubeconfig $config -n $NAMESPACE get pods"
  fi
  k -n "$NAMESPACE" rollout status "deploy/$RELEASE-console" --timeout=5m >/dev/null ||
    stop "the Console did not become ready. Check: kubectl --kubeconfig $config -n $NAMESPACE get pods"

  cat <<EOF

OpenKubes Console $version is running in the kind cluster $cluster.

1. Open the Console (keep this running in its own terminal):

     kubectl --kubeconfig $config -n $NAMESPACE port-forward svc/$RELEASE-console 8443:8787

   Then open https://localhost:8443 and accept the one-time warning for the
   chart-generated certificate.

2. Create the first Super Admin. Get a single-use setup code (valid 15 minutes)
   and enter it with the username and password you choose:

     kubectl --kubeconfig $config -n $NAMESPACE exec deploy/$RELEASE-console -- /nodejs/bin/node bff/cli/setupCode.mjs

Optional: trust the chart's CA instead of accepting the warning:

     kubectl --kubeconfig $config -n $NAMESPACE get secret $RELEASE-tls -o jsonpath='{.data.ca\\.crt}' | base64 -d > openkubes-console-ca.crt

Remove everything again: kind delete cluster --name $cluster
Chart documentation: https://github.com/openkubes/ok-console/tree/main/deploy/helm/openkubes-console
EOF
}

main "$@"
