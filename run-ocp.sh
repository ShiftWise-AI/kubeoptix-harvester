#!/usr/bin/env bash
set -Eeuo pipefail

usage() {
  cat <<'EOF'
Usage:
  run-ocp.sh [--namespaces "ns1 ns2"] [--tail-lines N] [--evidence-dir DIR]

Description:
  1. Collects artifacts from OpenShift namespaces
  2. Collects worker node YAMLs in /app/data/assessment/worknodes
  3. Stores all collected files in /app/data/assessment

Examples:
  ./run-ocp.sh --namespaces "app-a app-b"
EOF
}

fail() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [[ "${HARVESTER_SETTINGS_CAPTURED:-}" != "1" && "${1:-}" != "-h" && "${1:-}" != "--help" ]]; then
  HARVESTER_ANONYMIZE_APPLICATION_LOGS="$(
    python3 "$SCRIPT_DIR/src/collection_settings.py" capture
  )"
  export HARVESTER_ANONYMIZE_APPLICATION_LOGS
  export ENABLE_LOG_ANONYMIZATION="$HARVESTER_ANONYMIZE_APPLICATION_LOGS"
  export HARVESTER_SETTINGS_CAPTURED=1
fi
if [[ "${HARVESTER_METADATA_ACTIVE:-}" != "1" && "${1:-}" != "-h" && "${1:-}" != "--help" ]]; then
  exec python3 "$SCRIPT_DIR/src/collection_metadata.py" \
    --output-dir /app/data/assessment -- bash "$SCRIPT_DIR/run-ocp.sh" "$@"
fi
COLLECT_SCRIPT="$SCRIPT_DIR/collectors/oc_collect_all_namespaces.sh"
COLLECT_WORKNODES_SCRIPT="$SCRIPT_DIR/collectors/oc_collect_worknodes.sh"
REMOVE_SECRETS_SCRIPT="$SCRIPT_DIR/collectors/oc_remove_secret_manifests.sh"

NAMESPACES=""
TAIL_LINES="300"
EVIDENCE_DIR=""
FIXED_OUTPUT_DIR="/app/data/assessment"
COLLECTION_GUARD_OWNER=0
COLLECTION_GUARD_TOKEN=""

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || fail "Required command not found: $1"
}

cleanup_sensitive_artifacts_on_exit() {
  local status=$?
  trap - EXIT
  if ! bash "$REMOVE_SECRETS_SCRIPT" -d "$ARTIFACTS_DIR"; then
    printf 'ERROR: Could not sanitize collected artifacts in %s\n' "$ARTIFACTS_DIR" >&2
    status=1
  fi
  if (( COLLECTION_GUARD_OWNER == 1 )); then
    if (( status == 0 )); then
      python3 "$SCRIPT_DIR/src/collection_settings.py" complete \
        "$ARTIFACTS_DIR" --token "$COLLECTION_GUARD_TOKEN"
    elif [[ "$HARVESTER_ANONYMIZE_APPLICATION_LOGS" == "true" ]]; then
      python3 "$SCRIPT_DIR/src/collection_settings.py" block \
        "$ARTIFACTS_DIR" --token "$COLLECTION_GUARD_TOKEN" \
        --code "COLLECTION_FAILED" \
        --message "Collection failed before artifacts could be safely released"
    else
      python3 "$SCRIPT_DIR/src/collection_settings.py" complete \
        "$ARTIFACTS_DIR" --token "$COLLECTION_GUARD_TOKEN"
    fi
  fi
  exit "$status"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --namespaces)
      NAMESPACES="${2:-}"
      [[ -n "$NAMESPACES" ]] || fail "--namespaces requires at least one namespace"
      shift 2
      ;;
    --tail-lines)
      TAIL_LINES="${2:-}"
      [[ "$TAIL_LINES" =~ ^[0-9]+$ ]] || fail "--tail-lines requires a non-negative integer"
      shift 2
      ;;
    --evidence-dir)
      EVIDENCE_DIR="${2:-}"
      [[ -n "$EVIDENCE_DIR" && -d "$EVIDENCE_DIR" ]] || fail "--evidence-dir requires an existing directory"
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

mkdir -p "$FIXED_OUTPUT_DIR"
ARTIFACTS_DIR="$FIXED_OUTPUT_DIR"
require_cmd oc
require_cmd python3
if [[ "${HARVESTER_COLLECTION_GUARD_ACTIVE:-}" != "1" ]]; then
  COLLECTION_GUARD_TOKEN="$(
    python3 "$SCRIPT_DIR/src/collection_settings.py" start "$ARTIFACTS_DIR"
  )"
  COLLECTION_GUARD_OWNER=1
  export HARVESTER_COLLECTION_GUARD_ACTIVE=1
  export HARVESTER_COLLECTION_GUARD_TOKEN="$COLLECTION_GUARD_TOKEN"
fi

# Remove only legacy artifact roots that should no longer be generated.
find "/app/data" -mindepth 1 -maxdepth 1 -type d -name 'oc-health-artifacts-*' -exec rm -rf {} +

#if [[ ! -d "$VENV_DIR" ]]; then
#  echo "[INFO] Creating Python virtual environment..."
#  python3 -m venv "$VENV_DIR"
#fi
#
## shellcheck disable=SC1091
#source "$VENV_DIR/bin/activate"
#
#echo "[INFO] Installing Python dependencies..."
#pip install --upgrade pip >/dev/null
#pip install -r "$REQUIREMENTS_FILE"

[[ -f "$COLLECT_SCRIPT" ]] || fail "Collection script not found: $COLLECT_SCRIPT"
collect_args=(-o "$ARTIFACTS_DIR" --tail-lines "$TAIL_LINES")
if [[ -n "$NAMESPACES" ]]; then
  collect_args+=(--namespaces "$NAMESPACES")
fi
if [[ -n "$EVIDENCE_DIR" ]]; then
  collect_args+=(--evidence-dir "$EVIDENCE_DIR")
fi
[[ -f "$COLLECT_WORKNODES_SCRIPT" ]] || fail "Worker node collection script not found: $COLLECT_WORKNODES_SCRIPT"
[[ -f "$REMOVE_SECRETS_SCRIPT" ]] || fail "Secret removal script not found: $REMOVE_SECRETS_SCRIPT"

trap cleanup_sensitive_artifacts_on_exit EXIT
echo "[INFO] Removing sensitive artifacts left by previous runs..."
bash "$REMOVE_SECRETS_SCRIPT" -d "$ARTIFACTS_DIR"
python3 "$SCRIPT_DIR/src/collection_metadata.py" --snapshot

echo "[INFO] Step 1/3: collecting worker node YAMLs..."
bash "$COLLECT_WORKNODES_SCRIPT" -o "$ARTIFACTS_DIR"
echo "[PROGRESS] 10"

echo "[INFO] Step 2/3: collecting namespace artifacts..."
bash "$COLLECT_SCRIPT" "${collect_args[@]}"
echo "[PROGRESS] 90"

echo "[INFO] Step 3/3: sanitizing sensitive artifacts..."
bash "$REMOVE_SECRETS_SCRIPT" -d "$ARTIFACTS_DIR"
if [[ "$HARVESTER_ANONYMIZE_APPLICATION_LOGS" == "true" ]]; then
  python3 "$SCRIPT_DIR/src/anonymization.py" --logs-only "$ARTIFACTS_DIR"
fi
if (( COLLECTION_GUARD_OWNER == 1 )); then
  python3 "$SCRIPT_DIR/src/collection_settings.py" complete \
    "$ARTIFACTS_DIR" --token "$COLLECTION_GUARD_TOKEN"
fi
echo "[PROGRESS] 100"

trap - EXIT
printf '\n'
echo "[INFO] Collection finished successfully."
echo "[INFO] Final artifacts directory: $ARTIFACTS_DIR"
