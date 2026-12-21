#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"

usage() {
  cat <<'EOF'
Usage:
  oc_remove_secret_manifests.sh -d <directory> [--dry-run]

Description:
  Recursively removes YAML Secret manifests and redacts PEM private keys from
  collected artifacts. It removes any file whose private key cannot be redacted.
  Python 3 is required for private-key redaction.

Options:
  -d, --dir       Root directory to scan
  --dry-run       List sensitive artifacts without changing them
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

main() {
  local target_dir=""
  local dry_run="false"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      -d|--dir)
        target_dir="${2:-}"
        shift 2
        ;;
      --dry-run)
        dry_run="true"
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

  [[ -n "$target_dir" ]] || fail "Specify the directory with -d|--dir"
  [[ -d "$target_dir" ]] || fail "Directory not found: $target_dir"
  command -v python3 >/dev/null 2>&1 || fail "Command 'python3' not found in PATH"

  local found_count=0
  local secret_count=0
  local private_key_count=0
  local private_key_removed_count=0
  local file
  local files=()

  while IFS= read -r -d '' file; do
    files+=("$file")
  done < <(find "$target_dir" -type f -print0)

  local total_files=${#files[@]}
  show_progress "Scanning files" 0 "$total_files"

  for index in "${!files[@]}"; do
    file="${files[$index]}"
    local is_secret_manifest="false"
    local has_private_key="false"
    if [[ "$file" == *.yaml || "$file" == *.yml ]] \
      && grep -Eq '^[[:space:]]*kind:[[:space:]]*Secret([[:space:]]*$)' "$file"; then
      is_secret_manifest="true"
    fi
    if grep -Eq -- '-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----' "$file"; then
      has_private_key="true"
    fi

    if [[ "$is_secret_manifest" == "true" || "$has_private_key" == "true" ]]; then
      found_count=$((found_count + 1))
      if [[ "$dry_run" == "true" ]]; then
        log "Found sensitive artifact: $file"
      elif [[ "$is_secret_manifest" == "true" ]]; then
        secret_count=$((secret_count + 1))
        rm -f -- "$file"
      else
        if ! python3 - "$file" <<'PY'
import os
import re
import sys
import tempfile
from pathlib import Path

path = Path(sys.argv[1])
pattern = re.compile(
    rb"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----.*?-----END \1-----",
    re.DOTALL,
)
content = path.read_bytes()
redacted, count = pattern.subn(b"[PRIVATE_KEY_REDACTED]", content)
if not count:
    raise SystemExit(1)

mode = path.stat().st_mode & 0o777
descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
try:
    with os.fdopen(descriptor, "wb") as destination:
        destination.write(redacted)
    os.chmod(temporary, mode)
    os.replace(temporary, path)
except OSError:
    try:
        os.unlink(temporary)
    except FileNotFoundError:
        pass
    raise
PY
        then
          if rm -f -- "$file"; then
            private_key_removed_count=$((private_key_removed_count + 1))
          else
            fail "Could not redact or remove private-key material in: $file"
          fi
        else
          private_key_count=$((private_key_count + 1))
        fi
      fi
      if [[ "$dry_run" == "true" ]]; then
        if [[ "$is_secret_manifest" == "true" ]]; then
          secret_count=$((secret_count + 1))
        else
          private_key_count=$((private_key_count + 1))
        fi
      fi
    fi
    show_progress "Scanning files" "$((index + 1))" "$total_files"
  done
  clear_progress_line

  if [[ "$dry_run" != "true" ]]; then
    python3 "$ROOT_DIR/src/anonymization.py" "$target_dir"
  fi

  finish_status_line
  if [[ "$dry_run" == "true" ]]; then
    printf '[INFO] Dry-run: %d sensitive artifacts; %d Secret manifests; %d private-key files\n' \
      "$found_count" "$secret_count" "$private_key_count"
  else
    printf '[INFO] Sanitized: %d Secret manifests removed; %d private-key files redacted; %d unredactable files removed\n' \
      "$secret_count" "$private_key_count" "$private_key_removed_count"
  fi
}

main "$@"