#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [[ "${HARVESTER_SETTINGS_CAPTURED:-}" != "1" && "${1:-}" != "-h" && "${1:-}" != "--help" ]]; then
  HARVESTER_ANONYMIZE_APPLICATION_LOGS="$(
    python3 "$SCRIPT_DIR/../src/collection_settings.py" capture
  )"
  export HARVESTER_ANONYMIZE_APPLICATION_LOGS
  export ENABLE_LOG_ANONYMIZATION="$HARVESTER_ANONYMIZE_APPLICATION_LOGS"
  export HARVESTER_SETTINGS_CAPTURED=1
fi
if [[ "${HARVESTER_METADATA_ACTIVE:-}" != "1" && "${1:-}" != "-h" && "${1:-}" != "--help" ]]; then
  exec python3 "$SCRIPT_DIR/../src/collection_metadata.py" --entrypoint fixed -- bash "$0" "$@"
fi

usage() {
  cat <<'EOF'
Usage:
  oc_collect_namespace.sh -n <namespace> [-o <output_dir>] [--tail-lines <N>]
    [--evidence-file <json>] [--skip-rbac]

Description:
  Collects only the artifacts below from an OpenShift namespace, grouping them by
  namespace and application, along with additional namespaced resources:
    - pod logs
    - deployments
    - deploymentconfigs
    - statefulsets
    - configmaps
    - routes
    - services
    - jobs
    - replicasets
    - hpa
    - X.509 certificate metadata from Secrets, ConfigMaps, and Routes
    - TLS migration evidence from Routes and pods, including active Route probes
    - namespace and cluster network isolation evidence
    - SCC grants, workload security templates, and admitted Pod security evidence
    - cluster-wide RBAC and ServiceAccount evidence
    - PVC/PV correlation, CSI attachment, topology, snapshots, and recovery metadata
    - autoscaling, disruption budget, and replica evidence

  Main output:
    - <namespace>/apps/<app>/pod-logs/<pod>/<container>.log
    - <namespace>/resources/log-sampling/run-<id>/summary.json
    - <namespace>/apps/<app>/<resource-type>/<item-name>.yaml
    - <namespace>/apps/__no_app__/... (items without an application label)
    - <namespace>/resources/<resource-type>/<item-name>.yaml
    - <namespace>/resources/capacity/run-<unique-id>/inventory.json
    - <namespace>/resources/storage/run-<unique-id>/inventory.json
    - <namespace>/resources/autoscaling/run-<unique-id>/{snapshot,history}.json
    - <namespace>/resources/certificates/run-<unique-id>/...
    - <namespace>/resources/quantum-metadata/run-<unique-id>/evidence.json
    - <namespace>/resources/network-isolation/run-<unique-id>/inventory.json
    - _cluster/network-isolation/run-<unique-id>/inventory.json
    - <namespace>/resources/security-context/run-<unique-id>/inventory.json
    - _cluster/security-context/run-<unique-id>/inventory.json
    - _cluster/rbac/run-<unique-id>/inventory.json

  The cluster-wide RBAC inventory is collected unless --skip-rbac is supplied.
  Aggregated namespace collections use --skip-rbac for namespaces after the
  first namespace, since the inventory is cluster-wide.

Requirements:
  - oc installed
  - authenticated cluster session (oc whoami)
  - jq, openssl, base64, and python3
  - read access to Secrets, ConfigMaps, Routes, and pods
EOF
}

log() {
  local message="$*"
  render_status_line "[$(date '+%Y-%m-%d %H:%M:%S')] $message" "$PROGRESS_CURRENT" "$PROGRESS_TOTAL"
}

fail() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

PROGRESS_SPINNER_CHARS='⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏'
PROGRESS_SPINNER_INDEX=0
PROGRESS_CURRENT=0
PROGRESS_TOTAL=0

render_status_line() {
  local message="$1"
  local current="$2"
  local total="$3"

  local spinner="${PROGRESS_SPINNER_CHARS:PROGRESS_SPINNER_INDEX:1}"
  local percent=0
  local filled=0
  local empty=0
  local bar=""
  local i

  if (( total > 0 )); then
    percent=$(( current * 100 / total ))
    filled=$(( percent / 5 ))
  fi

  empty=$(( 20 - filled ))
  if (( filled < 0 )); then filled=0; fi
  if (( empty  < 0 )); then empty=0;  fi

  for ((i = 0; i < filled; i++)); do bar+='█'; done
  for ((i = 0; i < empty;  i++)); do bar+='░'; done

  local suffix=" |${bar}| ${current}/${total} (${percent}%)"
  local GREEN=$'\033[32m'
  local RESET=$'\033[0m'
  local suffix_colored=" ${GREEN}|${bar}|${RESET} ${current}/${total} (${percent}%)"
  local prefix="[${spinner}] "
  local term_cols="${COLUMNS:-$(tput cols 2>/dev/null || echo 80)}"
  local max_msg=$(( term_cols - ${#prefix} - ${#suffix} - 1 ))

  if (( max_msg > 3 && ${#message} > max_msg )); then
    message="${message:0:$(( max_msg - 3 ))}..."
  fi

  printf '\r\033[K%s%s%s' "$prefix" "$message" "$suffix_colored"
  PROGRESS_SPINNER_INDEX=$(((PROGRESS_SPINNER_INDEX + 1) % 10))
}

show_progress() {
  local message="$1"
  local current="$2"
  local total="$3"

  PROGRESS_CURRENT="$current"
  PROGRESS_TOTAL="$total"
  render_status_line "$message" "$current" "$total"
}

clear_progress_line() {
  printf '\r\033[K'
}

finish_status_line() {
  printf '\n'
}

emit_collection_progress() {
  local local_percent="$1"
  local progress_start="${COLLECTION_PROGRESS_START:-}"
  local progress_end="${COLLECTION_PROGRESS_END:-}"

  [[ "$progress_start" =~ ^[0-9]+$ ]] || return
  [[ "$progress_end" =~ ^[0-9]+$ ]] || return
  (( progress_end >= progress_start )) || return

  local progress=$(( progress_start + (progress_end - progress_start) * local_percent / 100 ))
  printf '\n[PROGRESS] %d\n' "$progress"
}

COLLECTION_GUARD_OWNER=0
COLLECTION_GUARD_TOKEN=""

cleanup_collection_guard_on_exit() {
  local status=$?
  local root="${ASSESSMENT_OUTPUT_DIR:-/app/data/assessment}"
  trap - EXIT
  if (( COLLECTION_GUARD_OWNER == 1 )); then
    if (( status == 0 )); then
      python3 "$SCRIPT_DIR/../src/collection_settings.py" complete \
        "$root" --token "$COLLECTION_GUARD_TOKEN"
    elif [[ "$HARVESTER_ANONYMIZE_APPLICATION_LOGS" == "true" ]]; then
      python3 "$SCRIPT_DIR/../src/collection_settings.py" block \
        "$root" --token "$COLLECTION_GUARD_TOKEN" \
        --code "COLLECTION_FAILED" \
        --message "Collection failed before artifacts could be safely released"
    else
      python3 "$SCRIPT_DIR/../src/collection_settings.py" complete \
        "$root" --token "$COLLECTION_GUARD_TOKEN"
    fi
  fi
  exit "$status"
}

sanitize_name() {
  local value="$1"
  value="${value//\//_}"
  value="${value//:/_}"
  value="${value// /_}"
  printf '%s' "$value"
}

resource_to_dir_name() {
  local kind="$1"
  case "$kind" in
    deployment)
      printf 'deployments'
      ;;
    deploymentconfig)
      printf 'deploymentconfigs'
      ;;
    statefulset)
      printf 'statefulsets'
      ;;
    configmap)
      printf 'configmaps'
      ;;
    route)
      printf 'routes'
      ;;
    service)
      printf 'services'
      ;;
    job)
      printf 'jobs'
      ;;
    replicaset)
      printf 'replicasets'
      ;;
    hpa)
      printf 'hpa'
      ;;
    *)
      printf '%s' "$kind"
      ;;
  esac
}

get_additional_resource_kinds() {
  cat <<'EOF'
activedocs.capabilities.3scale.net
datauploads.velero.io
operatorgroups.operators.coreos.com
alertingrules.monitoring.openshift.io
deletebackuprequests.velero.io
operatorpkis.network.operator.openshift.io
alertmanagerconfigs.monitoring.coreos.com
deploymentconfigs.apps.openshift.io
ossmconsoles.kiali.io
alertmanagers.monitoring.coreos.com
deployments.apps
overlappingrangeipreservations.whereabouts.cni.cncf.io
alertrelabelconfigs.monitoring.openshift.io
developeraccounts.capabilities.3scale.net
packagemanifests.packages.operators.coreos.com
apicasts.apps.3scale.net
developerusers.capabilities.3scale.net
persistentvolumeclaims
apimanagerbackups.apps.3scale.net
devworkspaceoperatorconfigs.controller.devfile.io
poddisruptionbudgets.policy
apimanagerrestores.apps.3scale.net
devworkspaceroutings.controller.devfile.io
podmonitors.monitoring.coreos.com
apimanagers.apps.3scale.net
devworkspaces.workspace.devfile.io
podnetworkconnectivitychecks.controlplane.operator.openshift.io
applicationauths.capabilities.3scale.net
devworkspacetemplates.workspace.devfile.io
pods
applications.capabilities.3scale.net
dnsrecords.ingress.operator.openshift.io
pods.metrics.k8s.io
appliedclusterresourcequotas.quota.openshift.io
downloadrequests.velero.io
podtemplates
awxbackups.awx.ansible.com
drivers.csi.ceph.io
podvolumebackups.velero.io
awxmeshingresses.awx.ansible.com
dynakubes.dynatrace.com
podvolumerestores.velero.io
awxrestores.awx.ansible.com
edgeconnects.dynatrace.com
precachingconfigs.ran.openshift.io
awxs.awx.ansible.com
egressfirewalls.k8s.ovn.org
preprovisioningimages.metal3.io
backends.capabilities.3scale.net
egressqoses.k8s.ovn.org
probes.monitoring.coreos.com
backingstores.noobaa.io
egressrouters.network.operator.openshift.io
products.capabilities.3scale.net
backuprepositories.velero.io
egressservices.k8s.ovn.org
profilebundles.compliance.openshift.io
backupstoragelocations.velero.io
elasticsearches.logging.openshift.io
profiles.compliance.openshift.io
backups.velero.io
encryptionkeyrotationcronjobs.csiaddons.openshift.io
profiles.tuned.openshift.io
baremetalhosts.metal3.io
encryptionkeyrotationjobs.csiaddons.openshift.io
projecthelmchartrepositories.helm.openshift.io
bmceventsubscriptions.metal3.io
endpoints
prometheuses.monitoring.coreos.com
bucketclasses.noobaa.io
endpointslices.discovery.k8s.io
prometheusrules.monitoring.coreos.com
events
proxyconfigpromotes.capabilities.3scale.net
recipes.ramendr.openshift.io
catalogsources.operators.coreos.com
firmwareschemas.metal3.io
reclaimspacecronjobs.csiaddons.openshift.io
centrals.platform.stackrox.io
hardwaredata.metal3.io
reclaimspacejobs.csiaddons.openshift.io
cephblockpoolradosnamespaces.ceph.rook.io
horizontalpodautoscalers.autoscaling
replicasets.apps
cephblockpools.ceph.rook.io
hostfirmwarecomponents.metal3.io
replicationcontrollers
cephbucketnotifications.ceph.rook.io
hostfirmwaresettings.metal3.io
resourcequotas
cephbuckettopics.ceph.rook.io
hostupdatepolicies.metal3.io
restores.velero.io
cephclients.ceph.rook.io
rolebindingrestrictions.authorization.openshift.io
cephclusters.ceph.rook.io
cephconnections.csi.ceph.io
rolebindings.rbac.authorization.k8s.io
cephcosidrivers.ceph.rook.io
ingresscontrollers.operator.openshift.io
cephfilesystemmirrors.ceph.rook.io
roles.rbac.authorization.k8s.io
cephfilesystems.ceph.rook.io
installplans.operators.coreos.com
routes.route.openshift.io
cephfilesystemsubvolumegroups.ceph.rook.io
ipaddressclaims.ipam.cluster.x-k8s.io
rules.compliance.openshift.io
cephnfses.ceph.rook.io
ipaddresses.ipam.cluster.x-k8s.io
scansettingbindings.compliance.openshift.io
cephobjectrealms.ceph.rook.io
ipamclaims.k8s.cni.cncf.io
scansettings.compliance.openshift.io
cephobjectstores.ceph.rook.io
ippools.whereabouts.cni.cncf.io
schedules.velero.io
cephobjectstoreusers.ceph.rook.io
jobs.batch
securedclusters.platform.stackrox.io
cephobjectzonegroups.ceph.rook.io
keycloakrealmimports.k8s.keycloak.org
securitypolicies.config.stackrox.io
cephobjectzones.ceph.rook.io
keycloaks.k8s.keycloak.org
serverstatusrequests.velero.io
cephrbdmirrors.ceph.rook.io
kialis.kiali.io
serviceaccounts
clientprofilemappings.csi.ceph.io
kibanas.logging.openshift.io
servicemeshcontrolplanes.maistra.io
clientprofiles.csi.ceph.io
kieapps.app.kiegroup.org
servicemeshmemberrolls.maistra.io
cloudstorages.oadp.openshift.io
leases.coordination.k8s.io
servicemeshmembers.maistra.io
clustergroupupgrades.ran.openshift.io
limitranges
servicemonitors.monitoring.coreos.com
clusterlogforwarders.logging.openshift.io
localvolumediscoveries.local.storage.openshift.io
services
clusterlogforwarders.observability.openshift.io
localvolumediscoveryresults.local.storage.openshift.io
statefulsets.apps
clusterloggings.logging.openshift.io
localvolumesets.local.storage.openshift.io
storageclassclaims.ocs.openshift.io
clusterserviceversions.operators.coreos.com
localvolumes.local.storage.openshift.io
storageclusterpeers.ocs.openshift.io
compliancecheckresults.compliance.openshift.io
logfilemetricexporters.logging.openshift.io
storageclusters.ocs.openshift.io
complianceremediations.compliance.openshift.io
machineautoscalers.autoscaling.openshift.io
storageconsumers.ocs.openshift.io
compliancescans.compliance.openshift.io
machinehealthchecks.machine.openshift.io
storageprofiles.ocs.openshift.io
compliancesuites.compliance.openshift.io
machinesets.machine.openshift.io
storagerequests.ocs.openshift.io
configmaps
machines.machine.openshift.io
storagesystems.odf.openshift.io
metal3remediations.infrastructure.cluster.x-k8s.io
subscriptions.operators.coreos.com
controlplanemachinesets.machine.openshift.io
metal3remediationtemplates.infrastructure.cluster.x-k8s.io
tailoredprofiles.compliance.openshift.io
costmanagementmetricsconfigs.costmanagement-metrics-cfg.openshift.io
namespacestores.noobaa.io
templateinstances.template.openshift.io
credentialsrequests.cloudcredential.openshift.io
network-attachment-definitions.k8s.cni.cncf.io
templates.template.openshift.io
cronjobs.batch
networkpolicies.networking.k8s.io
tenants.capabilities.3scale.net
csiaddonsnodes.csiaddons.openshift.io
nodeslicepools.whereabouts.cni.cncf.io
thanosrulers.monitoring.coreos.com
csistoragecapacities.storage.k8s.io
noobaaaccounts.noobaa.io
tuneds.tuned.openshift.io
custompolicydefinitions.capabilities.3scale.net
noobaas.noobaa.io
userdefinednetworks.k8s.ovn.org
customrules.compliance.openshift.io
objectbucketclaims.objectbucket.io
variables.compliance.openshift.io
daemonsets.apps
ocsinitializations.ocs.openshift.io
volumegroupreplications.replication.storage.openshift.io
datadownloads.velero.io
openapis.capabilities.3scale.net
volumereplications.replication.storage.openshift.io
dataimages.metal3.io
operatorconditions.operators.coreos.com
volumesnapshotlocations.velero.io
dataprotectionapplications.oadp.openshift.io
operatorconfigs.csi.ceph.io
volumesnapshots.snapshot.storage.k8s.io
EOF
}

resolve_app_name_for_resource() {
  local resource_kind="$1"
  local resource_name="$2"
  local namespace="$3"

  local app_name=""

  app_name="$(oc get "$resource_kind" "$resource_name" -n "$namespace" -o jsonpath='{.metadata.labels.app}' 2>/dev/null || true)"
  if [[ -z "$app_name" ]]; then
    app_name="$(oc get "$resource_kind" "$resource_name" -n "$namespace" -o jsonpath='{.metadata.labels.app\.kubernetes\.io/name}' 2>/dev/null || true)"
  fi
  if [[ -z "$app_name" ]]; then
    app_name="$(oc get "$resource_kind" "$resource_name" -n "$namespace" -o jsonpath='{.metadata.labels.name}' 2>/dev/null || true)"
  fi

  if [[ -z "$app_name" ]]; then
    app_name="__no_app__"
  fi

  printf '%s' "$(sanitize_name "$app_name")"
}

collect_installed_operator_packagemanifests() {
  local namespace="$1"
  local ns_dir="$2"
  local resource_dir="$ns_dir/resources/packagemanifests.packages.operators.coreos.com"
  local csv_json=""
  local subscriptions_json=""

  csv_json="$(oc get clusterserviceversions.operators.coreos.com -n "$namespace" -o json 2>/dev/null)" \
    || csv_json='{"items":[]}'
  subscriptions_json="$(oc get subscriptions.operators.coreos.com -n "$namespace" -o json 2>/dev/null)" \
    || subscriptions_json='{"items":[]}'

  mapfile -t needed_stems < <(python3 - "$csv_json" "$subscriptions_json" <<'PY'
import json
import re
import sys


def items(payload):
    if not isinstance(payload, dict):
        return []
    values = payload.get("items")
    return values if isinstance(values, list) else []


def csv_stem(name):
    if not isinstance(name, str):
        return ""
    match = re.match(r"^(.+)\.v\d", name)
    if match:
        return match.group(1)
    match = re.match(r"^(.+)\.(?:\d+)\.", name)
    if match:
        return match.group(1)
    return name


stems = set()
try:
    csv_payload = json.loads(sys.argv[1])
except (json.JSONDecodeError, TypeError):
    csv_payload = {}

try:
    subscriptions_payload = json.loads(sys.argv[2])
except (json.JSONDecodeError, TypeError):
    subscriptions_payload = {}

for csv in items(csv_payload):
    if not isinstance(csv, dict):
        continue
    metadata = csv.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    spec = csv.get("spec")
    spec = spec if isinstance(spec, dict) else {}

    for key in ("packageName", "package"):
        value = spec.get(key)
        if isinstance(value, str) and value:
            stems.add(value)

    name = metadata.get("name")
    stem = csv_stem(name)
    if stem:
        stems.add(stem)

    labels = metadata.get("labels")
    if isinstance(labels, dict):
        for key in labels:
            if not isinstance(key, str) or not key.startswith("operators.coreos.com/"):
                continue
            suffix = key[len("operators.coreos.com/"): ]
            if "." in suffix:
                stems.add(suffix.rsplit(".", 1)[0])
            else:
                stems.add(suffix)

for subscription in items(subscriptions_payload):
    if not isinstance(subscription, dict):
        continue
    spec = subscription.get("spec")
    spec = spec if isinstance(spec, dict) else {}
    package = spec.get("name")
    if isinstance(package, str) and package:
        stems.add(package)

for stem in sorted(stems):
    if stem:
        print(stem)
PY
  )

  local stem
  local safe_stem
  local out_file
  for stem in "${needed_stems[@]}"; do
    [[ -n "$stem" ]] || continue
    safe_stem="$(sanitize_name "$stem")"
    out_file="$resource_dir/${safe_stem}.yaml"
    mkdir -p "$resource_dir"
    HARVESTER_ARTIFACT_PATH="$out_file" \
      oc get "packagemanifest.packages.operators.coreos.com/$stem" -n "$namespace" -o yaml \
      >"$out_file" 2>/dev/null || rm -f -- "$out_file"
  done
}

# Collect core resource manifests and persist them under the namespace/application layout.
collect_resource_kind_items() {
  local namespace="$1"
  local ns_dir="$2"
  local resource_kind="$3"

  local dir_name
  dir_name="$(resource_to_dir_name "$resource_kind")"

  log "Collecting resource kind: $resource_kind"
  mapfile -t items < <(oc get "$resource_kind" -n "$namespace" -o name 2>/dev/null || true)

  local total_items=${#items[@]}
  if (( total_items == 0 )); then
    log "No items found for resource kind: $resource_kind"
    return
  fi

  show_progress "Processing $resource_kind" 0 "$total_items"
  for index in "${!items[@]}"; do
    local item="${items[$index]}"
    local item_name="${item#*/}"
    local app_name
    local safe_item
    local item_dir
    local out_file

    app_name="$(resolve_app_name_for_resource "$resource_kind" "$item_name" "$namespace")"
    safe_item="$(sanitize_name "$item_name")"
    item_dir="$ns_dir/apps/$app_name/$dir_name"
    out_file="$item_dir/${safe_item}.yaml"

    mkdir -p "$item_dir"
    HARVESTER_ARTIFACT_PATH="$out_file" \
      oc get "$item" -n "$namespace" -o yaml >"$out_file" 2>/dev/null || true

    show_progress "Processing $resource_kind" "$((index + 1))" "$total_items"
  done
  clear_progress_line
}

# Collect additional namespace-scoped resources from the curated list before app-level artifacts.
collect_additional_namespace_resources() {
  local namespace="$1"
  local ns_dir="$2"

  local resource_kind
  local resource_dir
  local safe_resource_kind

  local resource_kinds=()
  while IFS= read -r resource_kind; do
    [[ -n "$resource_kind" ]] || continue
    resource_kinds+=("$resource_kind")
  done < <(get_additional_resource_kinds)

  local total_kinds=${#resource_kinds[@]}
  log "Collecting additional namespace resources for namespace=$namespace"
  show_progress "Collecting namespace resources" 0 "$total_kinds"

  for index in "${!resource_kinds[@]}"; do
    resource_kind="${resource_kinds[$index]}"
    case "$resource_kind" in
      persistentvolumeclaims|volumesnapshots.snapshot.storage.k8s.io|\
      backups.velero.io|restores.velero.io|podvolumebackups.velero.io|\
      podvolumerestores.velero.io|volumesnapshotlocations.velero.io)
        continue
        ;;
    esac
    if [[ "$resource_kind" == "packagemanifests.packages.operators.coreos.com" ]]; then
      collect_installed_operator_packagemanifests "$namespace" "$ns_dir"
      show_progress "Collecting namespace resources" "$((index + 1))" "$total_kinds"
      emit_collection_progress "$(( (index + 1) * 30 / total_kinds ))"
      continue
    fi
    safe_resource_kind="$(sanitize_name "$resource_kind")"
    log "Collecting additional resource kind: $resource_kind"
    resource_dir="$ns_dir/resources/$safe_resource_kind"

    mapfile -t items < <(oc get "$resource_kind" -n "$namespace" -o name 2>/dev/null || true)

    for item in "${items[@]}"; do
      local item_name="${item#*/}"
      local safe_item="$(sanitize_name "$item_name")"
      local out_file="$resource_dir/${safe_item}.yaml"

      mkdir -p "$resource_dir"
      HARVESTER_ARTIFACT_PATH="$out_file" \
        oc get "$item" -n "$namespace" -o yaml >"$out_file" 2>/dev/null || true
    done

    show_progress "Collecting namespace resources" "$((index + 1))" "$total_kinds"
    emit_collection_progress "$(( (index + 1) * 30 / total_kinds ))"
  done
  clear_progress_line
  emit_collection_progress 30
}

# Collect pod logs and group them by application label after the namespace resources are gathered.
collect_pod_logs_grouped_by_app() {
  local namespace="$1"
  local ns_dir="$2"
  local tail_lines="$3"

  log "Collecting pod logs for namespace=$namespace"
  mapfile -t pods < <(oc get pods -n "$namespace" -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null)

  local total_pods=${#pods[@]}
  if (( total_pods == 0 )); then
    log "No pods found for namespace: $namespace"
    emit_collection_progress 95
    return
  fi

  show_progress "Collecting pod logs" 0 "$total_pods"
  for index in "${!pods[@]}"; do
    local pod="${pods[$index]}"
    [[ -n "$pod" ]] || continue

    local app_name
    local pods_logs_dir
    local pod_log

    app_name="$(resolve_app_name_for_resource "pod" "$pod" "$namespace")"
    pods_logs_dir="$ns_dir/apps/$app_name/pod-logs"
    pod_log="$pods_logs_dir/${pod}.log"

    mkdir -p "$pods_logs_dir"
    HARVESTER_ARTIFACT_PATH="$pod_log" \
      oc logs "$pod" -n "$namespace" --all-containers --tail="$tail_lines" >"$pod_log" 2>&1 || true

    show_progress "Collecting pod logs" "$((index + 1))" "$total_pods"
    emit_collection_progress "$(( 75 + (index + 1) * 20 / total_pods ))"
  done
  clear_progress_line
  emit_collection_progress 95
}

main() {
  local namespace=""
  local output_dir=""
  local requested_output_dir=""
  local tail_lines="300"
  local evidence_file=""
  local skip_rbac=false
  local fixed_output_dir="/app/data/assessment"
  local script_dir
  script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
  local certificate_script="$script_dir/oc_collect_certificates.sh"
  local capacity_script="$script_dir/../src/capacity_inventory.py"
  local storage_script="$script_dir/../src/storage_inventory.py"
  local autoscaling_script="$script_dir/../src/autoscaling_inventory.py"
  local quantum_script="$script_dir/../src/quantum_metadata.py"
  local network_script="$script_dir/../src/network_isolation.py"
  local security_script="$script_dir/../src/security_context.py"
  local log_script="$script_dir/../src/log_sampling.py"
  local rbac_script="$script_dir/../src/rbac_inventory.py"
  local sanitizer_script="$script_dir/oc_remove_secret_manifests.sh"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      -n|--namespace)
        namespace="${2:-}"
        shift 2
        ;;
      -o|--output-dir)
        requested_output_dir="${2:-}"
        [[ -n "$requested_output_dir" ]] || fail "$1 requires a directory"
        shift 2
        ;;
      --tail-lines)
        tail_lines="${2:-}"
        shift 2
        ;;
      --evidence-file)
        evidence_file="${2:-}"
        [[ -n "$evidence_file" && -f "$evidence_file" ]] || fail "$1 requires an existing file"
        shift 2
        ;;
      --skip-rbac)
        skip_rbac=true
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        fail "Invalid parameter: $1"
        ;;
    esac
  done

  [[ -n "$namespace" ]] || fail "Specify the namespace with -n|--namespace"
  [[ "$tail_lines" =~ ^[0-9]+$ ]] || fail "--tail-lines must be numeric"

  command -v oc >/dev/null 2>&1 || fail "Command 'oc' not found"
  oc whoami >/dev/null 2>&1 || fail "No authenticated OpenShift session. Run: oc login"
  [[ -f "$certificate_script" ]] || fail "Certificate collection script not found: $certificate_script"
  [[ -f "$capacity_script" ]] || fail "Capacity inventory script not found: $capacity_script"
  [[ -f "$storage_script" ]] || fail "Storage inventory script not found: $storage_script"
  [[ -f "$autoscaling_script" ]] || fail "Autoscaling inventory script not found: $autoscaling_script"
  [[ -f "$quantum_script" ]] || fail "TLS evidence script not found: $quantum_script"
  [[ -f "$network_script" ]] || fail "Network isolation script not found: $network_script"
  [[ -f "$security_script" ]] || fail "Security context script not found: $security_script"
  [[ -f "$rbac_script" ]] || fail "RBAC inventory script not found: $rbac_script"
  [[ -f "$sanitizer_script" ]] || fail "Artifact sanitizer not found: $sanitizer_script"
  for dependency in jq openssl base64 python3; do
    command -v "$dependency" >/dev/null 2>&1 || fail "Command '$dependency' not found"
  done

  output_dir="$fixed_output_dir"

  if [[ -n "$requested_output_dir" && "$requested_output_dir" != "$fixed_output_dir" ]]; then
    log "Ignoring custom output directory and using fixed path: $fixed_output_dir"
  fi

  local ns_dir="$output_dir/$namespace"
  mkdir -p "$ns_dir"
  ASSESSMENT_OUTPUT_DIR="$output_dir"
  if [[ "${HARVESTER_COLLECTION_GUARD_ACTIVE:-}" != "1" ]]; then
    COLLECTION_GUARD_TOKEN="$(
      python3 "$script_dir/../src/collection_settings.py" start "$output_dir"
    )"
    COLLECTION_GUARD_OWNER=1
    export HARVESTER_COLLECTION_GUARD_ACTIVE=1
    export HARVESTER_COLLECTION_GUARD_TOKEN="$COLLECTION_GUARD_TOKEN"
  fi
  trap cleanup_collection_guard_on_exit EXIT
  bash "$sanitizer_script" -d "$ns_dir"

  log "Starting simplified collection for namespace=$namespace"
  log "Step 1/11: collecting namespace resources"
  collect_additional_namespace_resources "$namespace" "$ns_dir"

  log "Step 2/11: collecting core resource manifests"
  local core_resource_kinds=(
    deployment deploymentconfig statefulset configmap route
    service job replicaset hpa
  )
  for index in "${!core_resource_kinds[@]}"; do
    collect_resource_kind_items "$namespace" "$ns_dir" "${core_resource_kinds[$index]}"
    emit_collection_progress "$(( 30 + (index + 1) * 45 / ${#core_resource_kinds[@]} ))"
  done

  log "Step 3/11: collecting application pod logs"
  finish_status_line
  local log_status=0
  python3 "$log_script" -n "$namespace" -o "$output_dir" --tail-lines "$tail_lines" || log_status=$?
  [[ "$log_status" -eq 0 || "$log_status" -eq 2 ]] \
    || fail "Log sampling failed with exit code $log_status"
  emit_collection_progress 95
  log "Sanitizing collected namespace artifacts"
  bash "$sanitizer_script" -d "$ns_dir"

  log "Step 4/11: collecting namespace capacity inventory"
  python3 "$capacity_script" -n "$namespace" -o "$output_dir"

  log "Step 5/11: collecting namespace storage inventory"
  finish_status_line
  local storage_status=0
  python3 "$storage_script" -n "$namespace" -o "$output_dir" || storage_status=$?
  [[ "$storage_status" -eq 0 || "$storage_status" -eq 2 ]] \
    || fail "Storage collection failed with exit code $storage_status"

  log "Step 6/11: collecting autoscaling and disruption evidence"
  finish_status_line
  local autoscaling_status=0
  python3 "$autoscaling_script" -n "$namespace" -o "$output_dir" || autoscaling_status=$?
  [[ "$autoscaling_status" -eq 0 || "$autoscaling_status" -eq 2 ]] \
    || fail "Autoscaling collection failed with exit code $autoscaling_status"

  log "Step 7/11: collecting network isolation evidence"
  finish_status_line
  local network_status=0
  python3 "$network_script" -n "$namespace" -o "$output_dir" || network_status=$?
  [[ "$network_status" -eq 0 || "$network_status" -eq 2 ]] \
    || fail "Network isolation collection failed with exit code $network_status"

  log "Step 8/11: collecting SCC and Pod security evidence"
  finish_status_line
  local security_status=0
  python3 "$security_script" -n "$namespace" -o "$output_dir" || security_status=$?
  [[ "$security_status" -eq 0 || "$security_status" -eq 2 ]] \
    || fail "Security context collection failed with exit code $security_status"

  log "Step 9/11: collecting cluster-wide RBAC evidence"
  finish_status_line
  local rbac_status=0
  if [[ "$skip_rbac" == true ]]; then
    log "Step 9/11: cluster-wide RBAC evidence already collected"
  else
    python3 "$rbac_script" -o "$output_dir" || rbac_status=$?
    [[ "$rbac_status" -eq 0 || "$rbac_status" -eq 2 ]] \
      || fail "RBAC collection failed with exit code $rbac_status"
  fi

  log "Step 10/11: collecting certificate metadata"
  finish_status_line
  local certificate_output certificate_run
  certificate_output="$(bash "$certificate_script" -n "$namespace" -o "$output_dir")"
  printf '%s\n' "$certificate_output"
  [[ "$certificate_output" == "[INFO] Certificate metadata collected in: "* ]] \
    || fail "Could not locate certificate metadata run"
  certificate_run="${certificate_output#\[INFO\] Certificate metadata collected in: }"

  log "Step 11/11: collecting TLS migration evidence and probing Routes"
  finish_status_line
  local quantum_args=(-n "$namespace" -o "$output_dir" --certificates-run "$certificate_run")
  if [[ -n "$evidence_file" ]]; then
    quantum_args+=(--evidence-file "$evidence_file")
  fi
  local quantum_status=0
  python3 "$quantum_script" "${quantum_args[@]}" || quantum_status=$?
  [[ "$quantum_status" -eq 0 || "$quantum_status" -eq 2 ]] \
    || fail "TLS evidence collection failed with exit code $quantum_status"
  if [[ "$HARVESTER_ANONYMIZE_APPLICATION_LOGS" == "true" ]]; then
    python3 "$script_dir/../src/anonymization.py" --logs-only "$output_dir"
  fi
  if (( COLLECTION_GUARD_OWNER == 1 )); then
    python3 "$script_dir/../src/collection_settings.py" complete \
      "$output_dir" --token "$COLLECTION_GUARD_TOKEN"
  fi
  trap - EXIT
  emit_collection_progress 100

  if [[ "$storage_status" -eq 2 || "$autoscaling_status" -eq 2 || "$network_status" -eq 2 || "$security_status" -eq 2 || "$rbac_status" -eq 2 || "$log_status" -eq 2 || "$quantum_status" -eq 2 ]]; then
    log "Collection artifacts saved, but storage, autoscaling, network, security context, RBAC, log or TLS evidence is incomplete: $ns_dir"
  else
    log "Collection completed. Output in: $ns_dir/apps and $ns_dir/resources"
  fi
  finish_status_line
  if [[ "$storage_status" -eq 2 || "$autoscaling_status" -eq 2 || "$network_status" -eq 2 || "$security_status" -eq 2 || "$rbac_status" -eq 2 || "$log_status" -eq 2 || "$quantum_status" -eq 2 ]]; then
    return 2
  fi
}

main "$@"
