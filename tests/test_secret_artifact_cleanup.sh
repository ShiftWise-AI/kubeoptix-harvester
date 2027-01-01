#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$ROOT/collectors/oc_remove_secret_manifests.sh"
FIXTURE="$(mktemp -d)"
trap 'rm -rf "$FIXTURE"' EXIT

cat > "$FIXTURE/secret.yaml" <<'EOF'
apiVersion: v1
kind: Secret
metadata:
  name: fake-secret
stringData:
  key: |
    -----BEGIN PRIVATE KEY-----
    fake-key-material
    -----END PRIVATE KEY-----
EOF

cat > "$FIXTURE/route.yaml" <<'EOF'
kind: Route
spec:
  tls:
    key: |
      -----BEGIN PRIVATE KEY-----
      fake-key-material
      -----END PRIVATE KEY-----
EOF

cat > "$FIXTURE/package.yaml" <<'EOF'
kind: PackageManifest
status:
  description: "-----BEGIN RSA PRIVATE KEY-----fake-key-material-----END RSA PRIVATE KEY-----"
EOF

cat > "$FIXTURE/truncated.txt" <<'EOF'
-----BEGIN PRIVATE KEY-----
incomplete-key-material
EOF

cat > "$FIXTURE/configmap.yaml" <<'EOF'
kind: ConfigMap
metadata:
  name: ordinary-config
data:
  openai-api-key: sk-openai1234567890abcdefghijklmnop
  stripe-key: sk-not-a-real-key-1234567890abcdefghijklmnop
EOF

bash "$SCRIPT" -d "$FIXTURE" --dry-run > "$FIXTURE/dry-run.log"
[[ -f "$FIXTURE/secret.yaml" ]] || { echo "dry-run deleted a Secret manifest" >&2; exit 1; }
grep -q 'BEGIN PRIVATE KEY' "$FIXTURE/route.yaml" \
  || { echo "dry-run redacted private-key material" >&2; exit 1; }
grep -q 'Dry-run: 4 sensitive artifacts; 1 Secret manifests; 3 private-key files' "$FIXTURE/dry-run.log" \
  || { echo "dry-run reported incorrect artifact counts" >&2; exit 1; }

bash "$SCRIPT" -d "$FIXTURE" > "$FIXTURE/cleanup.log"
[[ ! -e "$FIXTURE/secret.yaml" ]] || { echo "Secret manifest was not removed" >&2; exit 1; }
grep -q 'Sanitized: 1 Secret manifests removed; 2 private-key files redacted; 1 unredactable files removed' "$FIXTURE/cleanup.log" \
  || { echo "cleanup reported incorrect artifact counts" >&2; exit 1; }
for file in "$FIXTURE/route.yaml" "$FIXTURE/package.yaml"; do
  ! grep -Eq -- '-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----' "$file" \
    || { echo "private-key material remains in $file" >&2; exit 1; }
  grep -q 'PRIVATE_KEY_REDACTED' "$file" \
    || { echo "redaction marker missing from $file" >&2; exit 1; }
done
[[ ! -e "$FIXTURE/truncated.txt" ]] || { echo "unredactable private-key artifact was not removed" >&2; exit 1; }
[[ -f "$FIXTURE/configmap.yaml" ]] || { echo "unrelated manifest was removed" >&2; exit 1; }
grep -Eq 'sk-(openai|not-a-real-key)' "$FIXTURE/configmap.yaml" \
  || { echo "ConfigMap provider key was unexpectedly redacted" >&2; exit 1; }

echo "PASS: sensitive artifact cleanup"
