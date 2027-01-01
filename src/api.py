#!/usr/bin/env python3

import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import zipfile

from fastapi import BackgroundTasks, FastAPI, HTTPException
from pydantic import BaseModel
from starlette.background import BackgroundTask
from starlette.responses import FileResponse
import uvicorn

SRC_DIR = Path(__file__).resolve().parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from collection_settings import (  # noqa: E402
    SettingsInvalidError,
    SettingsUnavailableError,
    block_collection_guard,
    complete_collection_guard,
    fetch_log_anonymization_setting,
    read_collection_guard,
    start_collection_guard,
)


LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=LOG_LEVEL,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger("kubeoptix.api")
RUN_SCRIPT = "/app/run-ocp.sh"
PROGRESS_PREFIX = "[PROGRESS] "
NAMESPACE_STATUS_PREFIX = "[NAMESPACE_STATUS] "
NAMESPACE_STATUSES = {"pending", "running", "completed", "failed", "unavailable"}


app = FastAPI(
    title="KubeOptix Harvester API",
    description="KubeOptix Harvester REST API.",
    version="1.0.0",
)


class CollectRequest(BaseModel):
    namespaces: str


class CollectResponse(BaseModel):
    status: str
    message: str


class CleanupResponse(BaseModel):
    status: str
    message: str
    deleted_items: int


class NamespacesResponse(BaseModel):
    status: str
    count: int
    namespaces: list[str]


class ErrorDetail(BaseModel):
    code: str
    message: str


class ErrorResponse(BaseModel):
    detail: ErrorDetail


ASSESSMENT_DIR = Path("/app/data/assessment")
NAMESPACES_SCRIPT = "/app/collectors/oc_collect_namespaces.sh"
collection_state = {
    "progress": 0,
    "running": False,
    "state": "idle",
    "error": None,
    "namespace_statuses": [],
}
collection_state_lock = threading.Lock()

ASSESSMENT_COLLECTION_RUNNING = "ASSESSMENT_COLLECTION_RUNNING"
ASSESSMENT_NOT_FOUND = "ASSESSMENT_NOT_FOUND"
ASSESSMENT_INVALID_PATH = "ASSESSMENT_INVALID_PATH"
ASSESSMENT_EMPTY = "ASSESSMENT_EMPTY"
ASSESSMENT_DOWNLOAD_FAILED = "ASSESSMENT_DOWNLOAD_FAILED"
ASSESSMENT_BLOCKED = "ASSESSMENT_BLOCKED"
ANONYMIZATION_FAILED = "ANONYMIZATION_FAILED"
SETTINGS_UNAVAILABLE = "SETTINGS_UNAVAILABLE"
SETTINGS_INVALID = "SETTINGS_INVALID"

DOWNLOAD_ERROR_RESPONSES = {
    404: {"model": ErrorResponse},
    409: {"model": ErrorResponse},
    422: {"model": ErrorResponse},
    500: {"model": ErrorResponse},
    503: {"model": ErrorResponse},
}


def update_collection_progress(progress: int) -> None:
    if 0 <= progress <= 100:
        with collection_state_lock:
            collection_state["progress"] = min(progress, 99)


def initialize_namespace_statuses(namespaces: str) -> None:
    namespace_statuses = [
        {"namespace": namespace, "status": "pending"}
        for namespace in namespaces.split()
    ]
    with collection_state_lock:
        collection_state["namespace_statuses"] = namespace_statuses


def update_namespace_status(namespace: str, status: str) -> None:
    if status not in NAMESPACE_STATUSES:
        raise ValueError(f"invalid namespace status: {status}")

    with collection_state_lock:
        namespace_statuses = collection_state["namespace_statuses"]
        if not isinstance(namespace_statuses, list):
            return
        for item in namespace_statuses:
            if isinstance(item, dict) and item.get("namespace") == namespace:
                item["status"] = status


def parse_namespace_status_marker(marker: str) -> None:
    namespace, separator, status = marker.removeprefix(NAMESPACE_STATUS_PREFIX).rpartition(" ")
    if not separator or not namespace:
        raise ValueError("invalid namespace status marker")
    update_namespace_status(namespace, status)


def run_collection(namespaces: str, anonymize_application_logs: bool | None = None) -> None:
    logger.info("Starting collection script for namespaces: %s", namespaces)
    with collection_state_lock:
        known_namespaces = [
            item.get("namespace")
            for item in collection_state["namespace_statuses"]
            if isinstance(item, dict)
        ]
        should_initialize = known_namespaces != namespaces.split()
    if should_initialize:
        initialize_namespace_statuses(namespaces)

    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    if anonymize_application_logs is None:
        try:
            anonymize_application_logs = fetch_log_anonymization_setting()
        except SettingsUnavailableError as exc:
            failure = {
                "code": SETTINGS_UNAVAILABLE,
                "message": "Configurations service is unavailable; collection was not started",
            }
            logger.error("%s: %s", failure["code"], exc)
            with collection_state_lock:
                collection_state["running"] = False
                collection_state["state"] = "failed"
                collection_state["error"] = failure
                for item in collection_state["namespace_statuses"]:
                    if item["status"] in ("pending", "running"):
                        item["status"] = "unavailable"
            return
        except SettingsInvalidError as exc:
            failure = {
                "code": SETTINGS_INVALID,
                "message": "Configurations response is invalid; collection was not started",
            }
            logger.error("%s: %s", failure["code"], exc)
            with collection_state_lock:
                collection_state["running"] = False
                collection_state["state"] = "failed"
                collection_state["error"] = failure
                for item in collection_state["namespace_statuses"]:
                    if item["status"] in ("pending", "running"):
                        item["status"] = "unavailable"
            return
    env["HARVESTER_SETTINGS_CAPTURED"] = "1"
    env["HARVESTER_ANONYMIZE_APPLICATION_LOGS"] = str(anonymize_application_logs).lower()
    env["ENABLE_LOG_ANONYMIZATION"] = str(anonymize_application_logs).lower()
    try:
        guard_token = start_collection_guard(ASSESSMENT_DIR)
    except OSError as exc:
        logger.error("Failed to create collection guard: %s", exc)
        with collection_state_lock:
            collection_state["running"] = False
            collection_state["state"] = "failed"
            collection_state["progress"] = 0
            collection_state["error"] = {
                "code": "COLLECTION_FAILED",
                "message": "Failed to protect collection artifacts before starting",
            }
            for item in collection_state["namespace_statuses"]:
                if item["status"] in ("pending", "running"):
                    item["status"] = "unavailable"
        return
    env["HARVESTER_COLLECTION_GUARD_ACTIVE"] = "1"
    env["HARVESTER_COLLECTION_GUARD_TOKEN"] = guard_token

    failure: dict[str, str] | None = None
    try:
        process = subprocess.Popen(
            ["bash", RUN_SCRIPT, "--namespaces", namespaces],
            cwd="/app",
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )

        if process.stdout is not None:
            for line in process.stdout:
                msg = line.rstrip().replace("\r", "")
                if msg.startswith(PROGRESS_PREFIX):
                    try:
                        update_collection_progress(int(msg.removeprefix(PROGRESS_PREFIX)))
                    except ValueError:
                        logger.warning("Invalid collection progress marker: %s", msg)
                elif msg.startswith(NAMESPACE_STATUS_PREFIX):
                    try:
                        parse_namespace_status_marker(msg)
                    except ValueError:
                        logger.warning("Invalid namespace status marker: %s", msg)
                if msg:
                    logger.info("[collector] %s", msg)

        return_code = process.wait()
        if return_code == 0:
            logger.info("Collection script finished successfully")
        else:
            logger.error("Collection script failed with exit code: %s", return_code)
            failure = {"code": "COLLECTION_FAILED", "message": "Collection script failed"}
    except (OSError, UnicodeError):
        logger.exception("Failed to execute collection script")
        failure = {"code": "COLLECTION_FAILED", "message": "Failed to execute collection script"}
    finally:
        guard_error = read_collection_guard(ASSESSMENT_DIR)
        if failure is None and guard_error is None:
            complete_collection_guard(ASSESSMENT_DIR, guard_token)
        elif failure is None and guard_error.get("code") != "COLLECTION_INTERRUPTED":
            failure = guard_error
        elif failure is None:
            complete_collection_guard(ASSESSMENT_DIR, guard_token)
        elif guard_error is None or guard_error.get("code") == "COLLECTION_INTERRUPTED":
            if anonymize_application_logs:
                failure = {
                    "code": ANONYMIZATION_FAILED,
                    "message": "Collection failed before application logs were safely anonymized",
                }
                block_collection_guard(
                    ASSESSMENT_DIR,
                    failure["code"],
                    failure["message"],
                    guard_token,
                )
            else:
                complete_collection_guard(ASSESSMENT_DIR, guard_token)
        elif guard_error.get("code") in (ANONYMIZATION_FAILED, "COLLECTION_FAILED"):
            failure = guard_error
        with collection_state_lock:
            collection_state["running"] = False
            collection_state["state"] = "failed" if failure else "completed"
            collection_state["error"] = failure
            if failure is None:
                collection_state["progress"] = 100
            else:
                collection_state["progress"] = min(int(collection_state["progress"]), 99)
            for item in collection_state["namespace_statuses"]:
                if failure is None and item["status"] in ("pending", "running"):
                    item["status"] = "completed"
                elif failure is not None and item["status"] == "running":
                    item["status"] = "failed"
                elif failure is not None and item["status"] == "pending":
                    item["status"] = "unavailable"


def fetch_namespaces() -> dict[str, object]:
    logger.info("Starting namespaces script")

    if not os.path.isfile(NAMESPACES_SCRIPT):
        raise HTTPException(status_code=500, detail="script oc_collect_namespaces.sh not found")

    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"

    result = subprocess.run(
        ["bash", NAMESPACES_SCRIPT],
        cwd="/app",
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )

    output = (result.stdout or "").strip()
    if result.returncode != 0:
        logger.error("Namespaces script failed with exit code: %s", result.returncode)
        raise HTTPException(status_code=500, detail=output or "failed to list namespaces")

    try:
        payload = json.loads(output)
    except json.JSONDecodeError as exc:
        logger.exception("Namespaces script returned invalid JSON")
        raise HTTPException(status_code=500, detail="namespace script did not return valid JSON") from exc

    if not isinstance(payload, dict):
        raise HTTPException(status_code=500, detail="namespace script returned an invalid format")

    return payload


def build_tree(path: Path) -> dict:
    """Recursively build a directory tree similar to the Unix tree command."""
    if path.is_file():
        return {
            "name": path.name,
            "type": "file",
        }

    children = []
    try:
        entries = sorted(
            path.iterdir(),
            key=lambda entry: (
                not entry.is_dir(),
                entry.name.lower(),
            ),
        )
        for entry in entries:
            if entry.name.startswith("."):
                continue
            children.append(build_tree(entry))
    except PermissionError:
        return {
            "name": path.name,
            "type": "directory",
            "error": "Permission denied",
        }

    return {
        "name": path.name,
        "type": "directory",
        "children": children,
    }


def raise_api_error(status_code: int, code: str, message: str) -> None:
    raise HTTPException(
        status_code=status_code,
        detail={
            "code": code,
            "message": message,
        },
    )


def assessment_guard_error() -> dict[str, str] | None:
    return read_collection_guard(ASSESSMENT_DIR)


def raise_assessment_guard_error(error: dict[str, str]) -> None:
    raise_api_error(503, error["code"], error["message"])


def remove_temporary_file(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        logger.warning("Failed to remove temporary assessment archive: %s", path)


def assessment_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for current_root, directory_names, file_names in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        directory_names[:] = [
            name for name in directory_names if not (current_path / name).is_symlink()
        ]
        files.extend(
            current_path / name
            for name in file_names
            if not (current_path / name).is_symlink()
            and (current_path / name).is_file()
        )
    return files


def create_assessment_archive(root: Path, files: list[Path]) -> Path:
    with tempfile.NamedTemporaryFile(
        prefix="kubeoptix-assessment-",
        suffix=".zip",
        delete=False,
    ) as temporary_file:
        archive_path = Path(temporary_file.name)

    try:
        with zipfile.ZipFile(
            archive_path,
            mode="w",
            compression=zipfile.ZIP_DEFLATED,
        ) as archive:
            for file_path in files:
                archive.write(file_path, file_path.relative_to(root))
    except Exception:
        remove_temporary_file(archive_path)
        raise

    return archive_path


@app.get("/assessment", response_model=dict, tags=["collector"],
         responses={409: {"model": ErrorResponse}})
def assessment_tree():
    """Return the assessment directory tree."""
    with collection_state_lock:
        if collection_state["running"]:
            raise_api_error(
                409,
                ASSESSMENT_COLLECTION_RUNNING,
                "Assessment listing is unavailable while a collection is running",
            )
        guard_error = assessment_guard_error()
        if guard_error is not None:
            raise_assessment_guard_error(guard_error)
        root = Path(ASSESSMENT_DIR)
        if not root.exists():
            raise HTTPException(
                status_code=404,
                detail=f"Assessment directory not found: {ASSESSMENT_DIR}",
            )
        if not root.is_dir():
            raise HTTPException(
                status_code=400,
                detail=f"ASSESSMENT_DIR is not a directory: {ASSESSMENT_DIR}",
            )
        return build_tree(root)


@app.get(
    "/assessment/download",
    tags=["collector"],
    responses=DOWNLOAD_ERROR_RESPONSES,
)
def download_assessment() -> FileResponse:
    with collection_state_lock:
        if collection_state["running"]:
            raise_api_error(
                409,
                ASSESSMENT_COLLECTION_RUNNING,
                "Assessment download is unavailable while a collection is running",
            )
        guard_error = assessment_guard_error()
        if guard_error is not None:
            raise_assessment_guard_error(guard_error)

        if not ASSESSMENT_DIR.exists():
            raise_api_error(
                404,
                ASSESSMENT_NOT_FOUND,
                f"Assessment directory not found: {ASSESSMENT_DIR}",
            )

        if not ASSESSMENT_DIR.is_dir():
            raise_api_error(
                500,
                ASSESSMENT_INVALID_PATH,
                f"Assessment path is not a directory: {ASSESSMENT_DIR}",
            )

        files = assessment_files(ASSESSMENT_DIR)
        if not files:
            raise_api_error(
                422,
                ASSESSMENT_EMPTY,
                "Assessment directory contains no files to download",
            )

        try:
            archive_path = create_assessment_archive(ASSESSMENT_DIR, files)
        except Exception:
            logger.exception("Failed to create assessment archive")
            raise_api_error(
                500,
                ASSESSMENT_DOWNLOAD_FAILED,
                "Failed to create assessment archive",
            )

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return FileResponse(
        path=archive_path,
        media_type="application/zip",
        filename=f"assessment-{timestamp}.zip",
        background=BackgroundTask(remove_temporary_file, archive_path),
    )


@app.get("/health", tags=["infra"])
def healthcheck() -> dict[str, str]:
    return {"status": "ok"}


@app.post(
    "/collect",
    response_model=CollectResponse,
    tags=["collector"],
    responses={
        409: {"model": ErrorResponse},
        503: {"model": ErrorResponse},
    },
)
def collect(payload: CollectRequest, background_tasks: BackgroundTasks) -> CollectResponse:
    namespaces = payload.namespaces.strip()
    if not namespaces:
        raise HTTPException(status_code=400, detail="namespaces cannot be empty")

    if not os.path.isfile(RUN_SCRIPT):
        raise HTTPException(status_code=500, detail="script run-ocp.sh not found")

    with collection_state_lock:
        if collection_state["running"]:
            raise HTTPException(status_code=409, detail="a collection is already running")
        try:
            anonymize_application_logs = fetch_log_anonymization_setting()
        except SettingsUnavailableError:
            raise_api_error(
                503,
                SETTINGS_UNAVAILABLE,
                "Configurations service is unavailable; collection was not started",
            )
        except SettingsInvalidError:
            raise_api_error(
                503,
                SETTINGS_INVALID,
                "Configurations response is invalid; collection was not started",
            )
        guard_error = assessment_guard_error()
        if guard_error is not None and not anonymize_application_logs:
            raise_api_error(
                409,
                ASSESSMENT_BLOCKED,
                "Assessment artifacts are blocked; enable anonymization and rerun, or clean assessment data",
            )
        collection_state["progress"] = 0
        collection_state["running"] = True
        collection_state["state"] = "running"
        collection_state["error"] = None
        collection_state["namespace_statuses"] = [
            {"namespace": namespace, "status": "pending"}
            for namespace in namespaces.split()
        ]

    background_tasks.add_task(
        run_collection,
        namespaces,
        anonymize_application_logs,
    )
    return CollectResponse(
        status="accepted",
        message="Collection started in the background",
    )


@app.get("/collect/status", response_model=int, tags=["collector"])
def collection_status() -> int:
    with collection_state_lock:
        return int(collection_state["progress"])


@app.get("/collect/status/details", tags=["collector"])
def collection_status_details() -> dict[str, object]:
    with collection_state_lock:
        if not collection_state["running"] and collection_state["state"] == "idle":
            guard_error = assessment_guard_error()
            if guard_error is not None:
                collection_state["state"] = "failed"
                collection_state["error"] = guard_error
        return {
            "state": collection_state["state"],
            "progress": collection_state["progress"],
            "error": collection_state["error"],
            "namespace_statuses": [
                dict(item)
                for item in collection_state["namespace_statuses"]
                if isinstance(item, dict)
            ],
        }


@app.get("/namespaces", response_model=NamespacesResponse, tags=["collector"])
def list_namespaces() -> NamespacesResponse:
    payload = fetch_namespaces()
    namespaces = payload.get("namespaces", [])

    if not isinstance(namespaces, list):
        raise HTTPException(status_code=500, detail="namespaces field is invalid in the returned JSON")

    namespace_names: list[str] = []
    for namespace in namespaces:
        if isinstance(namespace, str):
            namespace_names.append(namespace)
        else:
            raise HTTPException(status_code=500, detail="namespaces field must contain only strings")

    return NamespacesResponse(
        status=str(payload.get("status", "ok")),
        count=int(payload.get("count", len(namespace_names))),
        namespaces=namespace_names,
    )


@app.delete("/assessment", response_model=CleanupResponse, tags=["collector"])
def cleanup_assessment_data() -> CleanupResponse:
    with collection_state_lock:
        if collection_state["running"]:
            raise_api_error(
                409,
                ASSESSMENT_COLLECTION_RUNNING,
                "Assessment data cannot be removed while a collection is running",
            )

        if not ASSESSMENT_DIR.exists():
            return CleanupResponse(
                status="ok",
                message="Assessment directory does not exist; nothing to clean",
                deleted_items=0,
            )

        if not ASSESSMENT_DIR.is_dir():
            raise HTTPException(status_code=500, detail="/app/data/assessment is not a directory")

        deleted_items = 0

        try:
            for child in ASSESSMENT_DIR.iterdir():
                if child.is_dir():
                    shutil.rmtree(child)
                else:
                    child.unlink()
                deleted_items += 1
        except Exception as exc:
            logger.exception("Error while cleaning assessment data")
            raise HTTPException(status_code=500, detail=f"failed to clean assessment data: {exc}") from exc
        collection_state["progress"] = 0
        collection_state["running"] = False
        collection_state["state"] = "idle"
        collection_state["error"] = None
        collection_state["namespace_statuses"] = []

    return CleanupResponse(
        status="ok",
        message="Assessment data removed successfully",
        deleted_items=deleted_items,
    )


if __name__ == "__main__":
    logger.info("Starting KubeOptix Harvester API")
    uvicorn.run(
        app,
        host=os.getenv("API_HOST", "0.0.0.0"),
        port=int(os.getenv("API_PORT", "8000")),
        reload=False,
        log_level=LOG_LEVEL.lower(),
        access_log=False,
    )