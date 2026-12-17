#!/usr/bin/env bash
set -Eeuo pipefail

if [[ "${HARVESTER_METADATA_ACTIVE:-}" != "1" && "${1:-}" != "-h" && "${1:-}" != "--help" ]]; then
  SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
  exec python3 "$SCRIPT_DIR/../src/collection_metadata.py" --entrypoint certificates -- bash "$0" "$@"
fi

usage() {
  cat <<'EOF'
Usage:
  oc_collect_certificates.sh -n <namespace> [-o <output_dir>]

Description:
  Extracts X.509 metadata from PEM certificates in Secret data, ConfigMap data
  and binaryData, and OpenShift Route TLS certificate/CA fields.
  Handles certificate chains. Does not save certificates, keys, or manifests.
  Requires an authenticated oc session, jq, openssl, and base64.

Output:
  <output_dir>/<namespace>/resources/certificates/run-<unique-id>/<kind>/<name>/<key>-<index>.txt
  Default output directory: /app/data/assessment
  Returns nonzero on read, decoding, or certificate parsing errors; partial
  metadata may be available. Requires read access to all three resource kinds.
EOF
}

fail() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

collect_headers() {
  local kind="$1" name="$2" key="$3"
  local line pem="" end_marker="" metadata details index=0 errors=0
  local destination="$RUN_DIR/$kind/$name"

  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    case "$line" in
      '-----BEGIN CERTIFICATE-----'|'-----BEGIN TRUSTED CERTIFICATE-----')
        if [[ -n "$pem" ]]; then
          printf 'ERROR: Incomplete certificate in %s/%s/%s\n' "$kind" "$name" "$key" >&2
          errors=1
        fi
        pem="$line"$'\n'
        end_marker="${line/BEGIN/END}"
        ;;
      *)
        [[ -n "$pem" ]] || continue
        pem+="$line"$'\n'
        [[ "$line" == "$end_marker" ]] || continue
        index=$((index + 1))
        if metadata="$(printf '%s' "$pem" | openssl x509 -noout \
          -nameopt RFC2253 -subject -issuer -serial -dates -sha256 -fingerprint \
          -ext subjectAltName,basicConstraints,keyUsage,extendedKeyUsage,subjectKeyIdentifier,authorityKeyIdentifier 2>/dev/null)" &&
          details="$(printf '%s' "$pem" | openssl x509 -noout -text 2>/dev/null | awk '
            /Version:/ && !version {
              sub(/^[[:space:]]*Version:[[:space:]]*/, "")
              print "certificate_version=" $0
              version = 1
            }
            !signature && /Signature Algorithm:/ {
              sub(/^[[:space:]]*Signature Algorithm:[[:space:]]*/, "")
              print "signature_algorithm=" $0
              signature = 1
            }
            /Public Key Algorithm:/ {
              sub(/^[[:space:]]*Public Key Algorithm:[[:space:]]*/, "")
              ec = ($0 ~ /(ecPublicKey|ECDSA| EC | EC$)/)
              print "public_key_algorithm=" $0
              key = 1
              next
            }
            key && /Public-Key:/ {
              sub(/^[[:space:]]*Public-Key:[[:space:]]*/, "")
              print "public_key_details=" $0
            }
            key && /ASN1 OID:/ {
              sub(/^[[:space:]]*ASN1 OID:[[:space:]]*/, "")
              print "public_key_oid=" $0
              if (ec) print "public_key_curve=" $0
              key = 0
            }
            key && /X509v3 extensions:|Signature Algorithm:/ { key = 0 }
          ')"; then
          mkdir -p "$destination" || return 1
          printf 'namespace=%s\nresource=%s/%s\nkey=%s\ncertificate_index=%s\n%s\n%s\n' \
            "$NAMESPACE" "$kind" "$name" "$key" "$index" "$metadata" "$details" \
            > "$destination/$key-$index.txt" || return 1
        else
          printf 'ERROR: Invalid certificate in %s/%s/%s (index %s)\n' \
            "$kind" "$name" "$key" "$index" >&2
          errors=1
        fi
        pem=""
        ;;
    esac
  done
  if [[ -n "$pem" ]]; then
    printf 'ERROR: Incomplete certificate in %s/%s/%s\n' "$kind" "$name" "$key" >&2
    errors=1
  fi
  return "$errors"
}

NAMESPACE=""
OUTPUT_DIR="/app/data/assessment"

while [[ $# -gt 0 ]]; do
  case "$1" in
    -n|--namespace)
      [[ -n "${2:-}" && "$2" != -* ]] || fail "$1 requires a namespace"
      NAMESPACE="$2"
      shift 2
      ;;
    -o|--output-dir)
      [[ -n "${2:-}" && "$2" != -* ]] || fail "$1 requires a directory"
      OUTPUT_DIR="$2"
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

[[ ${#NAMESPACE} -le 63 && "$NAMESPACE" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ ]] \
  || fail "A valid namespace is required (-n <namespace>)"
for dependency in oc jq openssl base64; do
  command -v "$dependency" >/dev/null 2>&1 || fail "Command '$dependency' not found in PATH"
done
oc whoami >/dev/null 2>&1 || fail "No authenticated OpenShift session. Run: oc login"

umask 077
mkdir -p "$OUTPUT_DIR/$NAMESPACE/resources/certificates"
RUN_DIR="$(mktemp -d "$OUTPUT_DIR/$NAMESPACE/resources/certificates/run-XXXXXXXX")"
ERRORS=0

for kind in secrets configmaps routes.route.openshift.io; do
  if ! payload="$(oc get "$kind" -n "$NAMESPACE" -o json 2>/dev/null)"; then
    printf 'ERROR: Could not read %s in namespace %s\n' "$kind" "$NAMESPACE" >&2
    ERRORS=1
    continue
  fi
  if ! entries="$(printf '%s' "$payload" | jq -r --arg kind "$kind" '
    .items[] |
    .metadata.name as $name |
    (if $kind == "secrets" then
      (.data // {} | to_entries[] | [.key, .value])
    elif $kind == "configmaps" then
      (.data // {} | to_entries[] | [.key, (.value | @base64)]),
      (.binaryData // {} | to_entries[] | [.key, .value])
    else
      (.spec.tls // {} | to_entries[] |
        select(.key == "certificate" or .key == "caCertificate" or
          .key == "destinationCACertificate") |
        select(.value != null) | [.key, (.value | @base64)])
    end) |
    [$name, .[0], .[1]] | @tsv
  ')"; then
    printf 'ERROR: Could not parse %s response\n' "$kind" >&2
    ERRORS=1
    continue
  fi
  unset payload
  while IFS=$'\t' read -r name key encoded; do
    [[ -n "$name" ]] || continue
    [[ "$name" =~ ^[a-z0-9][a-z0-9.-]*$ && "$key" =~ ^[a-zA-Z0-9._-]+$ ]] \
      || fail "Invalid resource name or data key in $kind"
    if ! printf '%s' "$encoded" | base64 --decode 2>/dev/null \
      | collect_headers "${kind%%.*}" "$name" "$key"; then
      printf 'ERROR: Could not extract metadata from %s/%s/%s\n' "$kind" "$name" "$key" >&2
      ERRORS=1
    fi
  done <<< "$entries"
  unset entries
done

if (( ERRORS > 0 )); then
  printf 'ERROR: Collection incomplete; partial metadata in: %s\n' "$RUN_DIR" >&2
else
  printf '[INFO] Certificate metadata collected in: %s\n' "$RUN_DIR"
fi
exit "$ERRORS"
