#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
TEST_DIR="$(mktemp -d)"
trap 'rm -rf -- "$TEST_DIR"' EXIT

cat >"$TEST_DIR/oc" <<'EOF'
#!/usr/bin/env bash
printf 'oc %s\n' "$*" >>"$TEST_DIR/calls"
case "$1 $2" in
  "whoami ") exit 0 ;;
  "get namespace") exit 0 ;;
  "get configmap")
    if [[ -f "$TEST_DIR/progress" ]]; then
      cat "$TEST_DIR/progress"
    else
      printf '\n\n'
    fi
    ;;
  "get buildconfig"|"get statefulset") printf 'harvester\n' ;;
  start-build*) echo build >>"$TEST_DIR/builds" ;;
  "rollout restart"|"rollout status") exit 0 ;;
  "get all") exit 0 ;;
  "create configmap")
    for argument in "$@"; do
      case "$argument" in
        --from-literal=fingerprint=*) fingerprint="${argument#--from-literal=fingerprint=}" ;;
        --from-literal=phase=*) phase="${argument#--from-literal=phase=}" ;;
      esac
    done
    printf '%s\n%s\n' "$fingerprint" "$phase"
    ;;
  "apply -f")
    input="$(cat)"
    fingerprint="$(sed -n '1p' <<<"$input")"
    phase="$(sed -n '2p' <<<"$input")"
    printf '%s\n%s\n' "$fingerprint" "$phase" >"$TEST_DIR/progress"
    ;;
  "delete configmap")
    rm -f -- "$TEST_DIR/progress"
    ;;
  *) printf 'Unexpected oc invocation: %s\n' "$*" >&2; exit 1 ;;
esac
EOF

cat >"$TEST_DIR/helm" <<'EOF'
#!/usr/bin/env bash
printf 'helm %s\n' "$*" >>"$TEST_DIR/calls"
if [[ "$1" == upgrade ]]; then
  count=0
  [[ -f "$TEST_DIR/upgrades" ]] && count="$(<"$TEST_DIR/upgrades")"
  count=$((count + 1))
  printf '%s\n' "$count" >"$TEST_DIR/upgrades"
  if [[ "$count" -eq 2 && -f "$TEST_DIR/fail-workload-once" ]]; then
    rm -f -- "$TEST_DIR/fail-workload-once"
    exit 42
  fi
fi
EOF

chmod +x "$TEST_DIR/oc" "$TEST_DIR/helm"
export TEST_DIR
export PATH="$TEST_DIR:$PATH"
touch "$TEST_DIR/fail-workload-once"
cd -- "$ROOT_DIR"

status=0
POST_INSTALL_CLEANUP=false bash ./install.sh -f ./helm/kubeoptix-harvester/values.example.yaml \
  >"$TEST_DIR/first-output" 2>&1 || status=$?
if [[ "$status" -ne 42 ]]; then
  cat "$TEST_DIR/first-output" >&2
  echo "Expected the first workload upgrade to fail with status 42; got $status" >&2
  exit 1
fi

POST_INSTALL_CLEANUP=false bash ./install.sh -f ./helm/kubeoptix-harvester/values.example.yaml \
  >"$TEST_DIR/resume-output" 2>&1

if [[ "$(<"$TEST_DIR/upgrades")" -ne 3 ]]; then
  cat "$TEST_DIR/resume-output" >&2
  cat "$TEST_DIR/calls" >&2
  exit 1
fi
[[ "$(wc -l <"$TEST_DIR/builds")" -eq 1 ]]
grep -q 'Build resources already installed. Skipping.' "$TEST_DIR/resume-output"
grep -q 'Build already completed. Skipping.' "$TEST_DIR/resume-output"
[[ ! -f "$TEST_DIR/progress" ]]

echo 'PASS: rerun resumes after the failed workload upgrade without rebuilding'
