#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
TEST_DIR="$(mktemp -d)"
trap 'rm -rf -- "$TEST_DIR"' EXIT
export CALLS="$TEST_DIR/calls"
mkdir -p "$TEST_DIR/bin"

cat > "$TEST_DIR/bin/oc" <<'EOF'
#!/usr/bin/env bash
printf 'oc %s\n' "$*" >> "$CALLS"
case "$1 $2" in
  "get buildconfig") printf 'harvester' ;;
  "get statefulset") printf 'harvester' ;;
  "start-build harvester") exit "${BUILD_EXIT:-0}" ;;
  "rollout restart") exit "${RESTART_EXIT:-0}" ;;
  "rollout status") exit "${ROLLOUT_EXIT:-0}" ;;
esac
EOF
cat > "$TEST_DIR/bin/helm" <<'EOF'
#!/usr/bin/env bash
printf 'helm %s\n' "$*" >> "$CALLS"
EOF
chmod +x "$TEST_DIR/bin/oc" "$TEST_DIR/bin/helm"
export PATH="$TEST_DIR/bin:$PATH"
export RELEASE=kubeoptix-harvester NS=shiftwise-ai WAIT_TIMEOUT=42s
export CHART_PATH="$ROOT/helm/kubeoptix-harvester"

for local_build in false true; do
  : > "$CALLS"
  BUILD_FROM_LOCAL="$local_build" bash "$ROOT/install.sh" \
    -f "$CHART_PATH/values.example.yaml" --skip-cleanup > "$TEST_DIR/output"
  if [[ "$local_build" == true ]]; then
    grep -q -- '--from-dir=. --follow --wait' "$CALLS"
  else
    grep -q 'oc start-build harvester -n shiftwise-ai --follow --wait' "$CALLS"
  fi
  grep -q 'oc rollout restart statefulset/harvester -n shiftwise-ai' "$CALLS"
  grep -q 'oc rollout status statefulset/harvester -n shiftwise-ai --timeout=42s' "$CALLS"
  build_line="$(grep -n 'oc start-build' "$CALLS" | cut -d: -f1)"
  restart_line="$(grep -n 'oc rollout restart' "$CALLS" | cut -d: -f1)"
  status_line="$(grep -n 'oc rollout status' "$CALLS" | cut -d: -f1)"
  [[ "$build_line" -lt "$restart_line" && "$restart_line" -lt "$status_line" ]]
done

for failure in BUILD_EXIT RESTART_EXIT ROLLOUT_EXIT; do
  : > "$CALLS"
  if env "$failure=1" bash "$ROOT/install.sh" \
    -f "$CHART_PATH/values.example.yaml" > "$TEST_DIR/output"; then
    echo "Expected installation failure: $failure" >&2
    exit 1
  fi
  ! grep -q 'Install completed successfully' "$TEST_DIR/output"
  ! grep -q 'Starting post-install cleanup' "$TEST_DIR/output"
  if [[ "$failure" == BUILD_EXIT ]]; then
    ! grep -q 'oc rollout' "$CALLS"
  elif [[ "$failure" == RESTART_EXIT ]]; then
    ! grep -q 'oc rollout status' "$CALLS"
  fi
done

echo "Installation rollout tests passed"
