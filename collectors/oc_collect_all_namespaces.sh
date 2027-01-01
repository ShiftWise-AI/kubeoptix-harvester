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
  oc_collect_all_namespaces.sh [-o <output_dir>] [--tail-lines <N>] [--namespaces "ns1 ns2"]
    [--evidence-dir <directory>]

Description:
  Executes the simplified collection for multiple namespaces and organizes the
  output by namespace/application.
  Collects pod logs, namespace resources, capacity and storage inventories,
  autoscaling, certificate, network isolation, SCC/Pod security, and cluster-wide RBAC evidence.
EOF
}

fail() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

COLLECT_SCRIPT="$SCRIPT_DIR/oc_collect_namespace.sh"

[[ -f "$COLLECT_SCRIPT" ]] || fail "Base script not found: $COLLECT_SCRIPT"

OUTPUT_DIR="/app/data/assessment"
REQUESTED_OUTPUT_DIR=""
TAIL_LINES="300"
NAMESPACES="default "
EVIDENCE_DIR=""
COLLECTION_GUARD_OWNER=0
COLLECTION_GUARD_TOKEN=""

cleanup_collection_guard_on_exit() {
  local status=$?
  trap - EXIT
  if (( COLLECTION_GUARD_OWNER == 1 )); then
    if (( status == 0 )); then
      python3 "$SCRIPT_DIR/../src/collection_settings.py" complete \
        "$OUTPUT_DIR" --token "$COLLECTION_GUARD_TOKEN"
    elif [[ "$HARVESTER_ANONYMIZE_APPLICATION_LOGS" == "true" ]]; then
      python3 "$SCRIPT_DIR/../src/collection_settings.py" block \
        "$OUTPUT_DIR" --token "$COLLECTION_GUARD_TOKEN" \
        --code "COLLECTION_FAILED" \
        --message "Collection failed before artifacts could be safely released"
    else
      python3 "$SCRIPT_DIR/../src/collection_settings.py" complete \
        "$OUTPUT_DIR" --token "$COLLECTION_GUARD_TOKEN"
    fi
  fi
  exit "$status"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -o|--output-dir)
      REQUESTED_OUTPUT_DIR="${2:-}"
      [[ -n "$REQUESTED_OUTPUT_DIR" ]] || fail "$1 requires a directory"
      shift 2
      ;;
    --tail-lines)
      TAIL_LINES="${2:-}"
      shift 2
      ;;
    --namespaces)
      NAMESPACES="${2:-}"
      shift 2
      ;;
    --evidence-dir)
      EVIDENCE_DIR="${2:-}"
      [[ -n "$EVIDENCE_DIR" && -d "$EVIDENCE_DIR" ]] || fail "$1 requires an existing directory"
      shift 2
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

[[ "$TAIL_LINES" =~ ^[0-9]+$ ]] || fail "--tail-lines must be numeric"
command -v oc >/dev/null 2>&1 || fail "Command 'oc' not found in PATH"
oc whoami >/dev/null 2>&1 || fail "No authenticated OpenShift session. Run: oc login"
if [[ -n "$REQUESTED_OUTPUT_DIR" && "$REQUESTED_OUTPUT_DIR" != "$OUTPUT_DIR" ]]; then
  echo "[WARN] Ignoring custom output directory and using fixed path: $OUTPUT_DIR"
fi
mkdir -p "$OUTPUT_DIR"
if [[ "${HARVESTER_COLLECTION_GUARD_ACTIVE:-}" != "1" ]]; then
  COLLECTION_GUARD_TOKEN="$(
    python3 "$SCRIPT_DIR/../src/collection_settings.py" start "$OUTPUT_DIR"
  )"
  COLLECTION_GUARD_OWNER=1
  export HARVESTER_COLLECTION_GUARD_ACTIVE=1
  export HARVESTER_COLLECTION_GUARD_TOKEN="$COLLECTION_GUARD_TOKEN"
fi
trap cleanup_collection_guard_on_exit EXIT

read -ra NAMESPACE_LIST <<< "$NAMESPACES"
TOTAL_NAMESPACES=${#NAMESPACE_LIST[@]}
(( TOTAL_NAMESPACES > 0 )) || fail "At least one namespace is required"
COLLECTION_INCOMPLETE=0

if [[ -n "$EVIDENCE_DIR" ]]; then
  for ns in "${NAMESPACE_LIST[@]}"; do
    [[ "$ns" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ && ${#ns} -le 63 ]] \
      || fail "Invalid namespace: $ns"
    [[ -f "$EVIDENCE_DIR/$ns.json" ]] || fail "Evidence file not found for namespace: $ns"
  done
fi

for index in "${!NAMESPACE_LIST[@]}"; do
  ns="${NAMESPACE_LIST[$index]}"
  progress_start=$(( 10 + index * 75 / TOTAL_NAMESPACES ))
  progress_end=$(( 10 + (index + 1) * 75 / TOTAL_NAMESPACES ))

  echo "[INFO] Collecting namespace: $ns"
  collect_args=(-n "$ns" -o "$OUTPUT_DIR" --tail-lines "$TAIL_LINES")
  if [[ -n "$EVIDENCE_DIR" ]]; then
    collect_args+=(--evidence-file "$EVIDENCE_DIR/$ns.json")
  fi
  if (( index > 0 )); then
    collect_args+=(--skip-rbac)
  fi
  echo "[NAMESPACE_STATUS] $ns running"
  if COLLECTION_PROGRESS_START="$progress_start" \
    COLLECTION_PROGRESS_END="$progress_end" \
    bash "$COLLECT_SCRIPT" "${collect_args[@]}"; then
    echo "[NAMESPACE_STATUS] $ns completed"
  else
    status=$?
    echo "[NAMESPACE_STATUS] $ns failed"
    if (( status == 2 )); then
      COLLECTION_INCOMPLETE=1
    else
      exit "$status"
    fi
  fi
done

if [[ "$HARVESTER_ANONYMIZE_APPLICATION_LOGS" == "true" ]]; then
  python3 "$SCRIPT_DIR/../src/anonymization.py" --logs-only "$OUTPUT_DIR"
fi
if (( COLLECTION_GUARD_OWNER == 1 )); then
  python3 "$SCRIPT_DIR/../src/collection_settings.py" complete \
    "$OUTPUT_DIR" --token "$COLLECTION_GUARD_TOKEN"
fi
trap - EXIT

if (( COLLECTION_INCOMPLETE )); then
  echo "[ERROR] Collection completed with incomplete storage, autoscaling, network, security context, RBAC, log or TLS evidence" >&2
  exit 2
fi

echo "[INFO] Collection completed in: $OUTPUT_DIR"
