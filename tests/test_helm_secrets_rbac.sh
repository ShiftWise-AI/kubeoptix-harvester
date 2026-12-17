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
[[ "$(grep -Fxc '    name: custom-account' <<<"$bindings")" -eq 5 ]]
[[ "$(grep -Fxc '    namespace: custom-namespace' <<<"$bindings")" -eq 5 ]]
[[ "$(grep -Fxc '  name: test-kubeoptix-harvester-network-isolation-reader' <<<"$bindings")" -eq 2 ]]
[[ "$(grep -Fxc '  name: test-kubeoptix-harvester-security-context-reader' <<<"$bindings")" -eq 2 ]]
[[ "$(grep -Fxc '  name: test-kubeoptix-harvester-additional-resources-reader' <<<"$bindings")" -eq 2 ]]

additional_role="$(helm template test "$CHART" -f "$VALUES" --show-only templates/clusterrole-additional-resources.yaml)"
printf '%s\n' "$additional_role" | python3 -c '
import json, sys
expected = {
    "": {"persistentvolumeclaims", "persistentvolumes", "pods"},
    "storage.k8s.io": {"storageclasses", "volumeattachments", "csidrivers"},
    "snapshot.storage.k8s.io": {"volumesnapshots", "volumesnapshotcontents"},
    "velero.io": {"backups", "restores"},
    "autoscaling.k8s.io": {"verticalpodautoscalers"},
    "monitoring.openshift.io": {"alertingrules", "alertrelabelconfigs"},
    "monitoring.coreos.com": {"alertmanagerconfigs", "alertmanagers", "podmonitors", "probes", "prometheuses", "prometheusrules", "servicemonitors", "thanosrulers"},
    "network.operator.openshift.io": {"operatorpkis"},
    "whereabouts.cni.cncf.io": {"overlappingrangeipreservations", "ippools", "nodeslicepools"},
    "controlplane.operator.openshift.io": {"podnetworkconnectivitychecks"},
    "ingress.operator.openshift.io": {"dnsrecords"},
    "helm.openshift.io": {"projecthelmchartrepositories"},
    "operator.openshift.io": {"ingresscontrollers"},
    "ipam.cluster.x-k8s.io": {"ipaddressclaims", "ipaddresses"},
    "k8s.cni.cncf.io": {"ipamclaims"},
    "infrastructure.cluster.x-k8s.io": {"metal3remediations", "metal3remediationtemplates"},
    "storage.k8s.io": {"csistoragecapacities"},
    "operators.coreos.com": {"operatorconditions"},
}
actual = {}
for line in sys.stdin:
    stripped = line.strip()
    if stripped.startswith("- apiGroups: "):
        group = json.loads(stripped.split(": ", 1)[1])[0]
    elif stripped.startswith("resources: "):
        actual[group] = set(json.loads(stripped.split(": ", 1)[1]))
    elif stripped.startswith("verbs: "):
        assert json.loads(stripped.split(": ", 1)[1]) == ["get", "list"]
assert actual == expected
'

statefulset="$(helm template test "$CHART" -f "$VALUES" --show-only templates/statefulset.yaml)"
if grep -Fq 'HARVESTER_TLS_CA_FILE' <<<"$statefulset"; then
  echo "TLS CA mount unexpectedly enabled by default" >&2
  exit 1
fi
if ! grep -Fq 'name: HARVESTER_TLS_ALLOW_UNVERIFIED' <<<"$statefulset"; then
  echo "Unverified TLS probing not enabled in example values" >&2
  exit 1
fi
grep -Fq 'value: "true"' <<<"$statefulset"
verified_statefulset="$(helm template test "$CHART" -f "$VALUES" --show-only templates/statefulset.yaml \
  --set routeTLS.allowUnverifiedProbe=false)"
if grep -Fq 'HARVESTER_TLS_ALLOW_UNVERIFIED' <<<"$verified_statefulset"; then
  echo "Unverified TLS probing unexpectedly enabled when disabled" >&2
  exit 1
fi
statefulset="$(helm template test "$CHART" -f "$VALUES" --show-only templates/statefulset.yaml \
  --set persistence.enabled=false --set routeTLS.trustedCA.configMapName=trusted-ca \
  --set routeTLS.trustedCA.key=roots.pem)"
grep -Fq 'name: HARVESTER_TLS_CA_FILE' <<<"$statefulset"
grep -Fq 'name: route-trusted-ca' <<<"$statefulset"
grep -Fq 'name: "trusted-ca"' <<<"$statefulset"
grep -Fq 'key: "roots.pem"' <<<"$statefulset"
grep -Fq 'readOnly: true' <<<"$statefulset"

network_role="$(helm template test "$CHART" -f "$VALUES" --show-only templates/clusterrole-network-isolation.yaml)"
grep -Fq 'resources: ["adminnetworkpolicies", "baselineadminnetworkpolicies"]' <<<"$network_role"
grep -Fq 'resources: ["ciliumnetworkpolicies", "ciliumclusterwidenetworkpolicies"]' <<<"$network_role"
grep -Fq 'resources: ["networks"]' <<<"$network_role"

security_role="$(helm template test "$CHART" -f "$VALUES" --show-only templates/clusterrole-security-context.yaml)"
grep -Fq 'resources: ["securitycontextconstraints"]' <<<"$security_role"
grep -Fq 'resources: ["roles", "rolebindings", "clusterroles", "clusterrolebindings"]' <<<"$security_role"
grep -Fq 'resources: ["namespaces", "serviceaccounts"]' <<<"$security_role"
[[ "$(grep -Fxc '    verbs: ["list"]' <<<"$security_role")" -eq 3 ]]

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
  if grep -Fq 'test-kubeoptix-harvester-security-context-reader' <<<"$output"; then
    echo "Security context RBAC unexpectedly rendered with $setting" >&2
    exit 1
  fi
  if grep -Fq 'test-kubeoptix-harvester-additional-resources-reader' <<<"$output"; then
    echo "Additional resources RBAC unexpectedly rendered with $setting" >&2
    exit 1
  fi
done
