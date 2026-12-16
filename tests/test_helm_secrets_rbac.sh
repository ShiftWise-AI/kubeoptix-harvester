#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
CHART="$ROOT_DIR/helm/kubeoptix-harvester"
VALUES="$CHART/values.example.yaml"

role="$(helm template test "$CHART" -f "$VALUES" --show-only templates/clusterrole-secrets.yaml)"
grep -Fxq 'kind: ClusterRole' <<<"$role"
grep -Fxq '  name: test-kubeoptix-harvester-secrets-reader' <<<"$role"
grep -Fxq '  - apiGroups: [""]' <<<"$role"
grep -Fxq '    resources: ["secrets"]' <<<"$role"
grep -Fxq '    verbs: ["list"]' <<<"$role"

bindings="$(helm template test "$CHART" -f "$VALUES" \
  --set serviceAccount.name=custom-account --set namespace.name=custom-namespace \
  --show-only templates/clusterrolebinding.yaml)"
[[ "$(grep -Fxc '  name: test-kubeoptix-harvester-secrets-reader' <<<"$bindings")" -eq 2 ]]
[[ "$(grep -Fxc '    name: custom-account' <<<"$bindings")" -eq 3 ]]
[[ "$(grep -Fxc '    namespace: custom-namespace' <<<"$bindings")" -eq 3 ]]
[[ "$(grep -Fxc '  name: test-kubeoptix-harvester-network-isolation-reader' <<<"$bindings")" -eq 2 ]]

network_role="$(helm template test "$CHART" -f "$VALUES" --show-only templates/clusterrole-network-isolation.yaml)"
grep -Fq 'resources: ["adminnetworkpolicies", "baselineadminnetworkpolicies"]' <<<"$network_role"
grep -Fq 'resources: ["ciliumnetworkpolicies", "ciliumclusterwidenetworkpolicies"]' <<<"$network_role"
grep -Fq 'resources: ["networks"]' <<<"$network_role"

for setting in rbac.createClusterRoleBinding=false deploy.enabled=false; do
  output="$(helm template test "$CHART" -f "$VALUES" --set "$setting")"
  if grep -Fq 'test-kubeoptix-harvester-secrets-reader' <<<"$output"; then
    echo "Secrets RBAC unexpectedly rendered with $setting" >&2
    exit 1
  fi
  if grep -Fq 'test-kubeoptix-harvester-network-isolation-reader' <<<"$output"; then
    echo "Network isolation RBAC unexpectedly rendered with $setting" >&2
    exit 1
  fi
done
