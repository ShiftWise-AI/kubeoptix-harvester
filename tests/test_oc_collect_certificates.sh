#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
COLLECTOR="$ROOT/collectors/oc_collect_certificates.sh"
FIXTURE_DIR="$(mktemp -d)"
export FIXTURE_DIR
export HARVESTER_SETTINGS_CAPTURED=1
export HARVESTER_ANONYMIZE_APPLICATION_LOGS=false
export ENABLE_LOG_ANONYMIZATION=false
trap 'rm -rf -- "$FIXTURE_DIR"' EXIT

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

mkdir "$FIXTURE_DIR/bin"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj '/CN=app.example.test' -addext 'subjectAltName=DNS:app.example.test' \
  -keyout "$FIXTURE_DIR/key.pem" -out "$FIXTURE_DIR/leaf.pem" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj '/CN=Test CA' -keyout "$FIXTURE_DIR/ca-key.pem" \
  -out "$FIXTURE_DIR/ca.pem" >/dev/null 2>&1
cat "$FIXTURE_DIR/leaf.pem" "$FIXTURE_DIR/ca.pem" > "$FIXTURE_DIR/chain.pem"

jq -n --rawfile chain "$FIXTURE_DIR/chain.pem" --rawfile key "$FIXTURE_DIR/key.pem" \
  '{items: [{metadata: {name: "app-tls"}, data: {
    "tls.crt": ($chain | @base64), "tls.key": ($key | @base64),
    "password": ("not a certificate" | @base64), "binary": "AAECAw=="
  }}]}' > "$FIXTURE_DIR/secrets.json"
jq -n --rawfile cert "$FIXTURE_DIR/ca.pem" \
  '{items: [{metadata: {name: "trust"}, data: {"ca.crt": $cert, "empty": ""},
    binaryData: {"binary.crt": ($cert | @base64)}}]}' > "$FIXTURE_DIR/configmaps.json"
jq -n --rawfile cert "$FIXTURE_DIR/leaf.pem" --rawfile ca "$FIXTURE_DIR/ca.pem" \
  --rawfile key "$FIXTURE_DIR/key.pem" \
  '{items: [{metadata: {name: "app"}, spec: {tls: {
    certificate: $cert, caCertificate: $ca, destinationCACertificate: $ca, key: $key
  }}}]}' > "$FIXTURE_DIR/routes.route.openshift.io.json"

cat > "$FIXTURE_DIR/bin/oc" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$*" == "whoami" ]]; then
  exit 0
fi
[[ "$#" == 6 && "$1" == get && "$3" == -n && "$4" == app-a && "$5" == -o && "$6" == json ]] \
  || { echo "Unexpected oc arguments" >&2; exit 1; }
if [[ "${DENY_CONFIGMAPS:-0}" == 1 && "$2" == configmaps ]]; then
  echo "Forbidden: secret-token" >&2
  exit 1
fi
cat "$FIXTURE_DIR/$2.json"
EOF
chmod +x "$FIXTURE_DIR/bin/oc"
export PATH="$FIXTURE_DIR/bin:$PATH"

bash "$COLLECTOR" -n app-a -o "$FIXTURE_DIR/output" > "$FIXTURE_DIR/log"
mapfile -t files < <(find "$FIXTURE_DIR/output" -type f -name '*.txt')
[[ "${#files[@]}" == 7 ]] || fail "Expected seven certificate metadata files"
[[ "$(find "$FIXTURE_DIR/output/app-a" -type f | wc -l)" == 7 ]] \
  || fail "Unexpected persisted source files"
manifest="$(find "$FIXTURE_DIR/output/_collection-metadata" -name manifest.json)"
jq -e '.artifacts | length == 7' "$manifest" >/dev/null \
  || fail "Certificate artifacts missing from collection manifest"
leaf="$(find "$FIXTURE_DIR/output/app-a/resources/certificates" -path '*/secrets/app-tls/tls.crt-1.txt')"
issuer="$(find "$FIXTURE_DIR/output/app-a/resources/certificates" -path '*/secrets/app-tls/tls.crt-2.txt')"
grep -q 'subject=CN=app.example.test' "$leaf" || fail "Missing leaf subject"
grep -q 'DNS:app.example.test' "$leaf" || fail "Missing SAN"
grep -q 'subject=CN=Test CA' "$issuer" || fail "Missing second chain certificate"
fingerprint="$(openssl x509 -in "$FIXTURE_DIR/leaf.pem" -noout -sha256 -fingerprint)"
grep -Fqx "$fingerprint" "$leaf" || fail "Wrong fingerprint"
for field in namespace=app-a resource=secrets/app-tls key=tls.crt certificate_index=1 \
  issuer= serial= notBefore= notAfter= signature_algorithm= public_key_algorithm= public_key_details=; do
  grep -q "^$field" "$leaf" || fail "Missing metadata: $field"
done
if grep -R -E -- '-----BEGIN|-----END|not a certificate' "$FIXTURE_DIR/output"; then
  fail "Source content was persisted"
fi
for source in leaf.pem key.pem; do
  body="$(sed -n '2p' "$FIXTURE_DIR/$source")"
  if grep -R -F -- "$body" "$FIXTURE_DIR/output"; then
    fail "Certificate or key body was persisted"
  fi
done
[[ "$(stat -c '%a' "$leaf")" == 600 ]] || fail "Metadata file permissions are not private"

bash "$COLLECTOR" -n app-a -o "$FIXTURE_DIR/output" > "$FIXTURE_DIR/log"
[[ "$(find "$FIXTURE_DIR/output/app-a/resources/certificates" -mindepth 1 -maxdepth 1 -type d -name 'run-*' | wc -l)" == 2 ]] \
  || fail "Repeated runs must not mix metadata"

if DENY_CONFIGMAPS=1 bash "$COLLECTOR" -n app-a -o "$FIXTURE_DIR/denied" \
  > "$FIXTURE_DIR/log" 2> "$FIXTURE_DIR/errors"; then
  fail "Read failures must return nonzero"
fi
grep -q 'Collection incomplete' "$FIXTURE_DIR/errors" || fail "Missing partial collection error"
! grep -q 'secret-token' "$FIXTURE_DIR/errors" || fail "Sensitive server message was exposed"
[[ "$(find "$FIXTURE_DIR/denied" -name '*.txt' | wc -l)" == 5 ]] \
  || fail "Independent resource kinds should still be collected"

mkdir "$FIXTURE_DIR/collectors"
mkdir "$FIXTURE_DIR/src"
cp "$ROOT/collectors/oc_collect_certificates.sh" "$FIXTURE_DIR/collectors/"
cp "$ROOT/collectors/oc_remove_secret_manifests.sh" "$FIXTURE_DIR/collectors/"
cp "$ROOT/src/quantum_metadata.py" "$FIXTURE_DIR/src/"
cp "$ROOT/src/capacity_inventory.py" "$FIXTURE_DIR/src/"
cp "$ROOT/src/storage_inventory.py" "$FIXTURE_DIR/src/"
cp "$ROOT/src/autoscaling_inventory.py" "$FIXTURE_DIR/src/"
cp "$ROOT/src/network_isolation.py" "$FIXTURE_DIR/src/"
cp "$ROOT/src/security_context.py" "$FIXTURE_DIR/src/"
cp "$ROOT/src/rbac_inventory.py" "$FIXTURE_DIR/src/"
cp "$ROOT/src/certificate_assessment.py" "$FIXTURE_DIR/src/"
cp "$ROOT/src/collection_metadata.py" "$FIXTURE_DIR/src/"
cp "$ROOT/src/collection_settings.py" "$FIXTURE_DIR/src/"
cp "$ROOT/src/log_sampling.py" "$FIXTURE_DIR/src/"
cp "$ROOT/src/anonymization.py" "$FIXTURE_DIR/src/"
export HARVESTER_METADATA_ACTIVE=1
jq -n '{items: [{
  kind: "Pod", apiVersion: "v1",
  metadata: {name: "app-pod", resourceVersion: "77"},
  spec: {containers: [{
    name: "web", image: "example/web",
    resources: {
      requests: {cpu: "250m", memory: "128Mi"},
      limits: {cpu: "1", memory: "512Mi"}
    }
  }]}
}]}' > "$FIXTURE_DIR/pods.json"
jq -n '{items: [{
  kind: "ResourceQuota", apiVersion: "v1",
  metadata: {name: "app-quota", resourceVersion: "42"},
  spec: {hard: {
    "requests.cpu": "4", "requests.memory": "8Gi", "requests.storage": "100Gi",
    pods: "20", "count/configmaps": "30"
  }},
  status: {hard: {"requests.cpu": "4", "requests.memory": "8Gi"},
           used: {"requests.cpu": "1500m", "requests.memory": "2Gi",
                  "requests.storage": "10Gi", pods: "3", "count/configmaps": "5"}}
}]}' > "$FIXTURE_DIR/resourcequotas.json"
jq -n '{items: [{
  kind: "LimitRange", apiVersion: "v1",
  metadata: {name: "container-defaults", resourceVersion: "9"},
  spec: {limits: [{
    type: "Container",
    default: {cpu: "1", memory: "512Mi"},
    defaultRequest: {cpu: "250m", memory: "128Mi"},
    max: {cpu: "2", memory: "1Gi"}
  }]}
}]}' > "$FIXTURE_DIR/limitranges.json"
sed "s|fixed_output_dir=\"/app/data/assessment\"|fixed_output_dir=\"$FIXTURE_DIR/integrated\"|" \
  "$ROOT/collectors/oc_collect_namespace.sh" > "$FIXTURE_DIR/collectors/oc_collect_namespace.sh"
sed "s|OUTPUT_DIR=\"/app/data/assessment\"|OUTPUT_DIR=\"$FIXTURE_DIR/integrated\"|" \
  "$ROOT/collectors/oc_collect_all_namespaces.sh" > "$FIXTURE_DIR/collectors/oc_collect_all_namespaces.sh"
cat > "$FIXTURE_DIR/bin/oc" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$*" == "whoami" ]]; then
  exit 0
fi
if [[ "$#" == 8 && "$1" == logs && "$2" == app-pod && "$3" == -n &&
      "$5" == -c && "$6" == web && "$7" == --timestamps && "$8" == --tail=300 ]]; then
  printf '2026-01-02T03:04:05Z INFO started\n'
  exit 0
fi
if [[ "$*" == "api-resources -o name" ]]; then
  printf '%s\n' networkpolicies.networking.k8s.io securitycontextconstraints.security.openshift.io
  exit 0
fi
if [[ "$*" == "get namespaces -o json" ]]; then
  printf '{"items":[{"metadata":{"name":"app-a","labels":{"team":"blue"}}}]}\n'
  exit 0
fi
if [[ "$*" == "get securitycontextconstraints.security.openshift.io -o json" ]]; then
  if [[ "${DENY_SCC:-0}" == 1 ]]; then
    echo "Forbidden: securitycontextconstraints" >&2
    exit 1
  fi
  printf '{"items":[{"kind":"SecurityContextConstraints","metadata":{"name":"restricted"},"runAsUser":{"type":"MustRunAsRange"}}]}\n'
  exit 0
fi
if [[ "$*" == "get clusterroles.rbac.authorization.k8s.io -o json" ||
      "$*" == "get clusterrolebindings.rbac.authorization.k8s.io -o json" ]]; then
  printf '{"items":[]}\n'
  exit 0
fi
if [[ "$*" == "get roles.rbac.authorization.k8s.io --all-namespaces -o json" ||
      "$*" == "get rolebindings.rbac.authorization.k8s.io --all-namespaces -o json" ||
      "$*" == "get serviceaccounts --all-namespaces -o json" ]]; then
  if [[ "${DENY_RBAC:-0}" == 1 && "$2" == roles.rbac.authorization.k8s.io ]]; then
    echo "Forbidden: roles" >&2
    exit 1
  fi
  printf '{"items":[]}\n'
  exit 0
fi
if [[ "$#" == 4 && "$1" == get && "$3" == -o && "$4" == json ]]; then
  case "$2" in
    persistentvolumes|storageclasses.storage.k8s.io|volumeattachments.storage.k8s.io|\
    csidrivers.storage.k8s.io|volumesnapshotcontents.snapshot.storage.k8s.io)
      printf '{"items":[]}\n'
      exit 0
      ;;
  esac
fi
[[ "$#" == 6 && "$1" == get && "$3" == -n && "$5" == -o ]] \
  || { echo "Unexpected oc arguments: $*" >&2; exit 1; }
case "$6" in
  json)
    case "$2" in
      horizontalpodautoscalers.v2.autoscaling)
        if [[ "${DENY_AUTOSCALING:-0}" == 1 ]]; then
          echo "Forbidden: horizontalpodautoscalers" >&2
          exit 1
        fi
        printf '{"items":[]}\n'
        exit 0
        ;;
      roles.rbac.authorization.k8s.io|rolebindings.rbac.authorization.k8s.io|serviceaccounts|\
      deployments.apps|statefulsets.apps|daemonsets.apps|replicasets.apps|\
      replicationcontrollers|jobs.batch|cronjobs.batch|poddisruptionbudgets.policy|\
      verticalpodautoscalers.autoscaling.k8s.io|deploymentconfigs.apps.openshift.io|\
      persistentvolumeclaims|volumesnapshots.snapshot.storage.k8s.io|\
      backups.velero.io|restores.velero.io)
        printf '{"items":[]}\n'
        exit 0
        ;;
    esac
    if [[ "${NO_TLS_ROUTES:-0}" == 1 && "$2" == routes.route.openshift.io ]]; then
      printf '{"items":[]}\n'
      exit 0
    fi
    if [[ "$2" == networkpolicies.networking.k8s.io ]]; then
      if [[ "${DENY_NETWORK:-0}" == 1 ]]; then
        echo "Forbidden: networkpolicies" >&2
        exit 1
      fi
      printf '{"items":[{"metadata":{"name":"deny","namespace":"%s"},"spec":{"podSelector":{},"policyTypes":["Ingress","Egress"]}}]}\n' "$4"
      exit 0
    fi
    if [[ "${NO_RESOURCE_QUOTA:-0}" == 1 && "$2" == resourcequotas ]]; then
      printf '{"items":[]}\n'
      exit 0
    fi
    if [[ "${DENY_SECRETS:-0}" == 1 && "$2" == secrets ]]; then
      echo "Forbidden: secrets" >&2
      exit 1
    fi
    cat "$FIXTURE_DIR/$2.json"
    ;;
  name|jsonpath=*) ;;
  *) echo "Unexpected output format: $6" >&2; exit 1 ;;
esac
EOF
chmod +x "$FIXTURE_DIR/bin/oc"

if bash "$FIXTURE_DIR/collectors/oc_collect_all_namespaces.sh" \
  --namespaces "app-a app-b" > "$FIXTURE_DIR/integrated.log" 2> "$FIXTURE_DIR/integrated-errors"; then
  fail "Failed TLS probes must return incomplete status"
else
  integrated_status=$?
  [[ "$integrated_status" -eq 2 ]] || fail "Failed TLS probes must return exit 2"
fi
grep -q 'WARNING: one or more TLS probes failed' "$FIXTURE_DIR/integrated-errors" \
  || fail "Missing TLS probe warning"
for namespace in app-a app-b; do
  log_summary="$(find "$FIXTURE_DIR/integrated/$namespace/resources/log-sampling" -name summary.json)"
  jq -e --arg namespace "$namespace" \
    '.namespace == $namespace and .status == "collected" and
     .pods[0].containers[0].status == "collected"' "$log_summary" >/dev/null \
    || fail "Log sampling is incomplete for $namespace"
  autoscaling="$(find "$FIXTURE_DIR/integrated/$namespace/resources/autoscaling" -name snapshot.json)"
  jq -e 'all(.resources[]; .status == "empty" or .status == "collected")' \
    "$autoscaling" >/dev/null || fail "Autoscaling inventory is incomplete for $namespace"
  [[ "$(find "$FIXTURE_DIR/integrated/$namespace/resources/certificates" -name '*.txt' | wc -l)" == 7 ]] \
    || fail "Missing certificate metadata for $namespace"
  leaf="$(find "$FIXTURE_DIR/integrated/$namespace/resources/certificates" -path '*/secrets/app-tls/tls.crt-1.txt')"
  grep -qx "namespace=$namespace" "$leaf" || fail "Wrong namespace in metadata"
  grep -q '^notAfter=' "$leaf" || fail "Missing certificate expiration in integrated output"
  evidence="$(find "$FIXTURE_DIR/integrated/$namespace/resources/quantum-metadata" -name 'evidence.json')"
  jq -e --arg namespace "$namespace" \
    '.namespace == $namespace and .tls_probe_enabled == true and
     .routes[0].tls_observation.status == "invalid_host" and
     .tls_probe_summary.status == "incomplete" and .tls_probe_summary.failed == 1 and
     .certificate_evidence.status == "collected" and
     (.certificate_evidence.certificates | length) == 7 and
     any(.certificate_evidence.certificates[];
         .resource == "secrets/app-tls" and .certificate_index == 1 and
         .public_key_algorithm == "rsaEncryption" and
         .extensions.subject_alternative_name.value[0] == "DNS:app.example.test")' \
    "$evidence" >/dev/null || fail "Missing structured TLS migration evidence for $namespace"
  network="$(find "$FIXTURE_DIR/integrated/$namespace/resources/network-isolation" -name inventory.json)"
  jq -e --arg namespace "$namespace" \
    '.namespace == $namespace and .policies["networkpolicies.networking.k8s.io"].items[0].spec.podSelector == {}' \
    "$network" >/dev/null || fail "Missing network isolation inventory for $namespace"
  cluster_path="$(jq -r '.cluster_inventory' "$network")"
  [[ -f "$FIXTURE_DIR/integrated/$cluster_path" ]] || fail "Missing cluster network inventory"
  security="$(find "$FIXTURE_DIR/integrated/$namespace/resources/security-context" -name inventory.json)"
  jq -e --arg namespace "$namespace" \
    '.namespace == $namespace and .pods.items[0].admitted_spec.containers[0].name == "web"
     and .pods.items[0].admission.scc_status == "not_available"' \
    "$security" >/dev/null || fail "Missing Pod security inventory for $namespace"
  security_cluster="$(jq -r '.cluster_inventory' "$security")"
  jq -e '.sccs.items[0].runAsUser.type == "MustRunAsRange"' \
    "$FIXTURE_DIR/integrated/$security_cluster" >/dev/null || fail "Missing SCC inventory"
done
[[ "$(find "$FIXTURE_DIR/integrated/_cluster/rbac" -name inventory.json | wc -l)" == 1 ]] \
  || fail "Aggregated namespace collection must produce one cluster-wide RBAC inventory"
for namespace in app-a app-b; do
  capacity="$(find "$FIXTURE_DIR/integrated/$namespace/resources/capacity" \
    -path '*/run-*/inventory.json' -print -quit)"
  [[ -n "$capacity" ]] || fail "Missing capacity inventory for $namespace"
  jq -e --arg namespace "$namespace" '
    .namespace == $namespace and
    .resource_quotas.status == "configured" and
    .resource_quotas.items[0].spec.hard["requests.cpu"] == "4" and
    .resource_quotas.items[0].status.used["requests.cpu"] == "1500m" and
    .resource_quotas.items[0].status.used["count/configmaps"] == "5" and
    .limit_ranges.items[0].spec.limits[0].defaultRequest.cpu == "250m" and
    .admitted_pod_resources[0].observation_stage == "after_admission" and
    .admitted_pod_resources[0].containers[0].limits.memory == "512Mi" and
    .sources[0].observed_at != null and
    .resource_quotas.items[0].source.resource_version == "42"
  ' "$capacity" >/dev/null || fail "Capacity inventory is incomplete for $namespace"
done
grep -q '^\[PROGRESS\] 85$' "$FIXTURE_DIR/integrated.log" \
  || fail "Missing final namespace progress"

if DENY_AUTOSCALING=1 NO_TLS_ROUTES=1 bash "$FIXTURE_DIR/collectors/oc_collect_all_namespaces.sh" \
  --namespaces app-autoscaling > "$FIXTURE_DIR/autoscaling.log" 2> "$FIXTURE_DIR/autoscaling-errors"; then
  fail "Incomplete autoscaling evidence must return a nonzero status"
else
  [[ "$?" == 2 ]] || fail "Expected incomplete autoscaling evidence status 2"
fi
autoscaling="$(find "$FIXTURE_DIR/integrated/app-autoscaling/resources/autoscaling" -name snapshot.json)"
jq -e '.resources.hpas | .status == "not_authorized" and .items == null' \
  "$autoscaling" >/dev/null || fail "Denied autoscaling evidence must be recorded"
find "$FIXTURE_DIR/integrated/app-autoscaling/resources/quantum-metadata" -name evidence.json | grep -q . \
  || fail "Collection must continue after incomplete autoscaling evidence"

if DENY_NETWORK=1 bash "$FIXTURE_DIR/collectors/oc_collect_all_namespaces.sh" \
  --namespaces "app-d app-e" > "$FIXTURE_DIR/network.log" 2> "$FIXTURE_DIR/network-errors"; then
  fail "Incomplete network isolation evidence must return a nonzero status"
else
  [[ "$?" == 2 ]] || fail "Expected incomplete network evidence status 2"
fi
grep -q 'Network isolation collection incomplete' "$FIXTURE_DIR/network-errors" \
  || fail "Missing network isolation error"
for namespace in app-d app-e; do
  network="$(find "$FIXTURE_DIR/integrated/$namespace/resources/network-isolation" -name inventory.json)"
  jq -e '.policies["networkpolicies.networking.k8s.io"] | .status == "error" and .items == null' \
    "$network" >/dev/null || fail "Denied network policy list must be recorded for $namespace"
done

NO_TLS_ROUTES=1 bash "$FIXTURE_DIR/collectors/oc_collect_all_namespaces.sh" \
  --namespaces app-f > "$FIXTURE_DIR/complete.log" \
  || fail "Successful network and TLS collection must return zero"

if DENY_RBAC=1 NO_TLS_ROUTES=1 bash "$FIXTURE_DIR/collectors/oc_collect_all_namespaces.sh" \
  --namespaces app-rbac > "$FIXTURE_DIR/rbac.log" 2> "$FIXTURE_DIR/rbac-errors"; then
  fail "Incomplete RBAC evidence must return a nonzero status"
else
  [[ "$?" == 2 ]] || fail "Expected incomplete RBAC evidence status 2"
fi
grep -q 'RBAC collection incomplete' "$FIXTURE_DIR/rbac-errors" \
  || fail "Missing RBAC collection error"
find "$FIXTURE_DIR/integrated/_cluster/rbac" -name inventory.json -exec \
  jq -e 'select(.roles.status == "error" and .roles.items == null and .status == "incomplete")' {} \; \
  | grep -q '"incomplete"' || fail "Missing incomplete RBAC inventory"

if DENY_SCC=1 NO_TLS_ROUTES=1 bash "$FIXTURE_DIR/collectors/oc_collect_all_namespaces.sh" \
  --namespaces "app-g app-h" > "$FIXTURE_DIR/security.log" 2> "$FIXTURE_DIR/security-errors"; then
  fail "Incomplete SCC evidence must return a nonzero status"
else
  [[ "$?" == 2 ]] || fail "Expected incomplete SCC evidence status 2"
fi
grep -q 'Security context collection incomplete' "$FIXTURE_DIR/security-errors" \
  || fail "Missing SCC collection error"
for namespace in app-g app-h; do
  security="$(find "$FIXTURE_DIR/integrated/$namespace/resources/security-context" -name inventory.json)"
  security_cluster="$(jq -r '.cluster_inventory' "$security")"
  jq -e '.sccs | .status == "error" and .items == null' \
    "$FIXTURE_DIR/integrated/$security_cluster" >/dev/null || fail "Denied SCC must not be empty"
done

rbac_count_before="$(find "$FIXTURE_DIR/integrated/_cluster/rbac" -name inventory.json | wc -l)"
NO_RESOURCE_QUOTA=1 COLLECTION_PROGRESS_START=0 COLLECTION_PROGRESS_END=100 \
  bash "$FIXTURE_DIR/collectors/oc_collect_namespace.sh" \
  -n app-c > "$FIXTURE_DIR/no-quota.log" 2> "$FIXTURE_DIR/no-quota-errors" \
  || [[ "$?" -eq 2 ]] \
  || fail "Failed TLS probes must return exit 2 from namespace collection"
no_quota="$(find "$FIXTURE_DIR/integrated/app-c/resources/capacity" \
  -path '*/run-*/inventory.json' -print -quit)"
[[ -n "$no_quota" ]] || fail "Missing inventory when no quota is configured"
jq -e '.resource_quotas == {status: "not_configured", items: []}' "$no_quota" \
  >/dev/null || fail "Missing quota must be explicitly reported"
rbac_count="$(find "$FIXTURE_DIR/integrated/_cluster/rbac" -name inventory.json | wc -l)"
[[ "$rbac_count" -eq "$((rbac_count_before + 1))" ]] \
  || fail "Isolated namespace collection must add cluster-wide RBAC evidence (before=$rbac_count_before, after=$rbac_count)"

mkdir "$FIXTURE_DIR/evidence"
printf '%s\n' '{"namespace":"app-a","evidence":[{"category":"pki","subject":"issuer","status":"passed","source":"operator","observed_at":"2026-01-02T03:04:05Z","details":{"operation":"revocation"},"references":[]}]}' \
  > "$FIXTURE_DIR/evidence/app-a.json"
if bash "$FIXTURE_DIR/collectors/oc_collect_all_namespaces.sh" \
  --namespaces "app-a app-b" --evidence-dir "$FIXTURE_DIR/evidence" \
  > "$FIXTURE_DIR/log" 2> "$FIXTURE_DIR/errors"; then
  fail "Missing namespace evidence file must be rejected"
fi
grep -q 'Evidence file not found' "$FIXTURE_DIR/errors" || fail "Missing evidence file error"
printf '{"namespace":"app-b","evidence":[]}\n' > "$FIXTURE_DIR/evidence/app-b.json"
bash "$FIXTURE_DIR/collectors/oc_collect_all_namespaces.sh" \
  --namespaces "app-a app-b" --evidence-dir "$FIXTURE_DIR/evidence" > "$FIXTURE_DIR/log" \
  || [[ "$?" -eq 2 ]] \
  || fail "Failed TLS probes must return exit 2 with operator evidence"
mapfile -t evidence_files < <(find "$FIXTURE_DIR/integrated/app-a/resources/quantum-metadata" -name evidence.json)
jq -s -e 'any(.[]; any(.declared_evidence[]; .category == "pki" and .details.operation == "revocation"))' \
  "${evidence_files[@]}" >/dev/null || fail "Operator evidence was not passed through to the report"

printf '%s\n' '{"namespace":"wrong","evidence":[]}' > "$FIXTURE_DIR/evidence/app-q.json"
if bash "$FIXTURE_DIR/collectors/oc_collect_all_namespaces.sh" \
  --namespaces app-q --evidence-dir "$FIXTURE_DIR/evidence" \
  > "$FIXTURE_DIR/invalid-evidence.log" 2> "$FIXTURE_DIR/invalid-evidence-errors"; then
  fail "Invalid TLS evidence input must still fail collection"
fi
grep -q 'TLS evidence collection failed with exit code 1' "$FIXTURE_DIR/invalid-evidence-errors" \
  || fail "Missing TLS evidence collection failure"

if DENY_SECRETS=1 bash "$FIXTURE_DIR/collectors/oc_collect_all_namespaces.sh" \
  --namespaces app-a > "$FIXTURE_DIR/integrated.log" 2> "$FIXTURE_DIR/errors"; then
  fail "Namespace collection must fail when certificate collection fails"
fi
grep -q 'Collection incomplete' "$FIXTURE_DIR/errors" || fail "Missing integrated collection error"
if grep -q '^\[PROGRESS\] 85$' "$FIXTURE_DIR/integrated.log"; then
  fail "Failed certificate collection must not report completed progress"
fi

unset HARVESTER_METADATA_ACTIVE
jq -n --rawfile cert "$FIXTURE_DIR/leaf.pem" \
  '{items: [{metadata: {name: "broken"}, data: {
    "invalid.crt": ("-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----" | @base64),
    "partial.crt": ("-----BEGIN CERTIFICATE-----\nincomplete" | @base64),
    "bad-base64": "!!!",
    "valid.crt": ($cert | @base64)
  }}]}' > "$FIXTURE_DIR/secrets.json"
if bash "$COLLECTOR" -n app-a -o "$FIXTURE_DIR/broken" \
  > "$FIXTURE_DIR/log" 2> "$FIXTURE_DIR/errors"; then
  fail "Malformed certificates or base64 must return nonzero"
fi
grep -q 'Invalid certificate' "$FIXTURE_DIR/errors" || fail "Missing invalid certificate error"
grep -q 'Incomplete certificate' "$FIXTURE_DIR/errors" || fail "Missing incomplete certificate error"
grep -q 'bad-base64' "$FIXTURE_DIR/errors" || fail "Missing base64 decoding error"
[[ "$(find "$FIXTURE_DIR/broken" -name '*.txt' | wc -l)" == 6 ]] \
  || fail "Invalid certificates must not produce files or prevent valid extraction"

for kind in secrets configmaps routes.route.openshift.io; do
  printf '{"items":[]}\n' > "$FIXTURE_DIR/$kind.json"
done
bash "$COLLECTOR" -n app-a -o "$FIXTURE_DIR/empty" > "$FIXTURE_DIR/log"
[[ "$(find "$FIXTURE_DIR/empty/app-a" -type f | wc -l)" == 0 ]] \
  || fail "Empty namespaces must not create metadata"
manifest="$(find "$FIXTURE_DIR/empty/_collection-metadata" -name manifest.json)"
jq -e '[.sources[] | select(.command == "oc get" and .status == "empty")] | length == 3' \
  "$manifest" >/dev/null || fail "Empty resources missing from collection manifest"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -subj '/CN=ec.example.test' -keyout "$FIXTURE_DIR/ec-key.pem" \
  -out "$FIXTURE_DIR/ec.pem" >/dev/null 2>&1
jq -n --rawfile cert "$FIXTURE_DIR/ec.pem" \
  '{items: [{metadata: {name: "ec"}, data: {"tls.crt": ($cert | @base64)}}]}' \
  > "$FIXTURE_DIR/secrets.json"
bash "$COLLECTOR" -n app-a -o "$FIXTURE_DIR/ec-output" > "$FIXTURE_DIR/log"
ec="$(find "$FIXTURE_DIR/ec-output" -name 'tls.crt-1.txt')"
grep -q '^public_key_curve=prime256v1$' "$ec" || fail "Missing EC public key curve"
grep -q '^signature_algorithm=ecdsa-with-SHA256$' "$ec" || fail "Missing EC signature algorithm"

if bash "$COLLECTOR" -n > "$FIXTURE_DIR/log" 2> "$FIXTURE_DIR/errors"; then
  fail "Missing namespace must be rejected"
fi
if bash "$COLLECTOR" -n ../escape -o "$FIXTURE_DIR/output" \
  > "$FIXTURE_DIR/log" 2> "$FIXTURE_DIR/errors"; then
  fail "Invalid namespace must be rejected"
fi

printf 'PASS: certificate metadata collection\n'
