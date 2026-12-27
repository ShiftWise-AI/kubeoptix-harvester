#!/usr/bin/env python3
from __future__ import annotations

import argparse
import http.client
import json
import math
import os
from pathlib import Path
import sys
from urllib.parse import urlsplit
import uuid


DEFAULT_CONFIGURATIONS_SERVICE_URL = "http://configurations-api:8000"
DEFAULT_SETTINGS_TIMEOUT_SECONDS = 5.0
SETTINGS_UNAVAILABLE = "SETTINGS_UNAVAILABLE"
SETTINGS_INVALID = "SETTINGS_INVALID"
COLLECTION_PENDING_MARKER = ".kubeoptix-collection-pending.json"
COLLECTION_BLOCKED_MARKER = ".kubeoptix-collection-blocked.json"


class SettingsUnavailableError(RuntimeError):
    code = SETTINGS_UNAVAILABLE


class SettingsInvalidError(RuntimeError):
    code = SETTINGS_INVALID


def settings_endpoint(base_url: str | None = None) -> str:
    raw_url = base_url if base_url is not None else os.getenv(
        "CONFIGURATIONS_SERVICE_URL",
    )
    configured = (raw_url or DEFAULT_CONFIGURATIONS_SERVICE_URL).strip().rstrip("/")
    parsed = urlsplit(configured)
    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise SettingsUnavailableError("Configurations service URL is invalid")
    if configured.endswith("/system-settings"):
        return configured
    return f"{configured}/system-settings"


def settings_timeout_seconds() -> float:
    raw = os.getenv(
        "CONFIGURATIONS_SETTINGS_TIMEOUT_SECONDS",
        str(DEFAULT_SETTINGS_TIMEOUT_SECONDS),
    )
    try:
        timeout = float(raw)
    except ValueError as exc:
        raise SettingsUnavailableError("Configurations request timeout is invalid") from exc
    if timeout <= 0 or not math.isfinite(timeout):
        raise SettingsUnavailableError("Configurations request timeout is invalid")
    return timeout


def fetch_log_anonymization_setting() -> bool:
    endpoint = urlsplit(settings_endpoint())
    connection_type = (
        http.client.HTTPSConnection
        if endpoint.scheme == "https"
        else http.client.HTTPConnection
    )
    connection: http.client.HTTPConnection | None = None
    try:
        connection = connection_type(
            endpoint.hostname,
            endpoint.port,
            timeout=settings_timeout_seconds(),
        )
        connection.request(
            "GET",
            endpoint.path or "/",
            headers={"Accept": "application/json"},
        )
        response = connection.getresponse()
        if response.status != 200:
            raise SettingsUnavailableError("Configurations service is unavailable")
        payload = response.read(1_048_577)
    except (http.client.HTTPException, TimeoutError, OSError) as exc:
        raise SettingsUnavailableError("Configurations service is unavailable") from exc
    finally:
        if connection is not None:
            connection.close()

    if len(payload) > 1_048_576:
        raise SettingsInvalidError("Configurations response is invalid")
    try:
        document = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SettingsInvalidError("Configurations response is invalid") from exc
    if not isinstance(document, dict):
        raise SettingsInvalidError("Configurations response is invalid")
    value = document.get("anonymizeApplicationLogs")
    if not isinstance(value, bool):
        raise SettingsInvalidError(
            "Configurations response must contain a boolean anonymizeApplicationLogs"
        )
    return value


def capture_setting() -> bool:
    value = fetch_log_anonymization_setting()
    os.environ["HARVESTER_SETTINGS_CAPTURED"] = "1"
    os.environ["HARVESTER_ANONYMIZE_APPLICATION_LOGS"] = str(value).lower()
    os.environ["ENABLE_LOG_ANONYMIZATION"] = str(value).lower()
    return value


def captured_setting() -> bool:
    if os.environ.get("HARVESTER_SETTINGS_CAPTURED") != "1":
        return capture_setting()
    value = os.environ.get("HARVESTER_ANONYMIZE_APPLICATION_LOGS", "")
    if value == "true":
        return True
    if value == "false":
        return False
    raise SettingsInvalidError("Captured anonymization setting is invalid")


def start_collection_guard(root: Path) -> str:
    root.mkdir(parents=True, exist_ok=True)
    token = uuid.uuid4().hex
    marker = {
        "token": token,
        "state": "running",
    }
    (root / COLLECTION_PENDING_MARKER).write_text(
        json.dumps(marker, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return token


def complete_collection_guard(root: Path, token: str | None = None) -> None:
    pending = root / COLLECTION_PENDING_MARKER
    blocked = root / COLLECTION_BLOCKED_MARKER
    if token and pending.exists():
        try:
            document = json.loads(pending.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            document = {}
        if document.get("token") not in (None, token):
            return
    pending.unlink(missing_ok=True)
    blocked.unlink(missing_ok=True)


def clear_collection_block(root: Path) -> None:
    (root / COLLECTION_BLOCKED_MARKER).unlink(missing_ok=True)


def block_collection_guard(
    root: Path,
    code: str,
    message: str,
    token: str | None = None,
) -> None:
    root.mkdir(parents=True, exist_ok=True)
    pending = root / COLLECTION_PENDING_MARKER
    blocked = root / COLLECTION_BLOCKED_MARKER
    if blocked.exists():
        return
    if token and pending.exists():
        try:
            document = json.loads(pending.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            document = {}
        if document.get("token") not in (None, token):
            return
    payload = {"code": code, "message": message}
    blocked.write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")
    pending.unlink(missing_ok=True)


def read_collection_guard(root: Path) -> dict[str, str] | None:
    blocked = root / COLLECTION_BLOCKED_MARKER
    pending = root / COLLECTION_PENDING_MARKER
    if blocked.exists():
        try:
            payload = json.loads(blocked.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {
                "code": "ASSESSMENT_BLOCKED",
                "message": "Assessment artifacts are blocked until cleanup is performed",
            }
        if (
            isinstance(payload, dict)
            and isinstance(payload.get("code"), str)
            and isinstance(payload.get("message"), str)
        ):
            return {"code": payload["code"], "message": payload["message"]}
        return {
            "code": "ASSESSMENT_BLOCKED",
            "message": "Assessment artifacts are blocked until cleanup is performed",
        }
    if pending.exists():
        return {
            "code": "COLLECTION_INTERRUPTED",
            "message": "Assessment artifacts are blocked because collection was interrupted; clean or rerun collection",
        }
    return None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "action",
        choices=("capture", "start", "complete", "block"),
    )
    parser.add_argument("root", nargs="?", type=Path)
    parser.add_argument("--token")
    parser.add_argument("--code", default="COLLECTION_FAILED")
    parser.add_argument("--message", default="Collection failed before artifacts could be safely released")
    args = parser.parse_args()

    try:
        if args.action == "capture":
            print(str(capture_setting()).lower())
            return 0
        if args.root is None:
            parser.error(f"{args.action} requires root")
        if args.action == "start":
            print(start_collection_guard(args.root))
        elif args.action == "complete":
            complete_collection_guard(args.root, args.token)
        else:
            block_collection_guard(args.root, args.code, args.message, args.token)
        return 0
    except (SettingsUnavailableError, SettingsInvalidError) as exc:
        print(f"ERROR: {exc.code}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
