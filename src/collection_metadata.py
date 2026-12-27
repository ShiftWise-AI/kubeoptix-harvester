#!/usr/bin/env python3
"""Run a collection and record a sanitized, per-artifact provenance manifest."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any
import uuid


DEFAULT_RETENTION_HOURS = 24


def retention_hours():
    value = os.environ.get("HARVESTER_RETENTION_HOURS", str(DEFAULT_RETENTION_HOURS))
    if not re.fullmatch(r"[1-9][0-9]*", value):
        raise RuntimeError(
            f"HARVESTER_RETENTION_HOURS must be a positive integer: {value}"
        )
    return int(value)


def apply_artifact_retention(root, protected_manifest, now=None, hours=None):
    """Keep the current metadata manifest and remove only expired run snapshots."""
    root = root.resolve()
    if now is None:
        now = datetime.now(timezone.utc)
    if hours is None:
        hours = retention_hours()
    cutoff = now - timedelta(hours=hours)
    deleted = []

    protected_manifest = protected_manifest.resolve()
    metadata_root = root / "_collection-metadata"
    if metadata_root.is_dir():
        for manifest_dir in sorted(metadata_root.glob("run-*")):
            if (not manifest_dir.is_dir() or manifest_dir.is_symlink()
                    or manifest_dir.resolve() == protected_manifest.parent):
                continue
            try:
                manifest_dir.resolve().relative_to(metadata_root.resolve())
            except ValueError:
                continue
            shutil.rmtree(manifest_dir)
            deleted.append(str(manifest_dir.relative_to(root)))

    protected_run_dirs = set()
    try:
        manifest = json.loads(protected_manifest.read_text(encoding="utf-8"))
        for artifact in manifest.get("artifacts", []):
            path = artifact.get("path")
            if not isinstance(path, str):
                continue
            parts = Path(path).parts
            for index, part in enumerate(parts):
                if part.startswith("run-"):
                    protected_run_dirs.add(root.joinpath(*parts[:index + 1]).resolve())
                    break
    except (OSError, json.JSONDecodeError, AttributeError) as exc:
        raise RuntimeError(f"could not read current collection manifest: {exc}") from exc

    for run_dir in sorted(root.rglob("run-*")):
        if not run_dir.is_dir() or run_dir.is_symlink():
            continue
        try:
            run_dir.resolve().relative_to(root)
        except ValueError:
            continue
        if run_dir.resolve() in protected_run_dirs:
            continue
        if run_dir.resolve() == protected_manifest.parent:
            continue
        modified = datetime.fromtimestamp(run_dir.stat().st_mtime, tz=timezone.utc)
        if modified < cutoff:
            shutil.rmtree(run_dir)
            deleted.append(str(run_dir.relative_to(root)))

    return {"retention_hours": hours, "deleted": deleted,
            "protected_manifest": str(protected_manifest.relative_to(root))}


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def fingerprint(path):
    stat = path.stat()
    return (stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)


def files(root):
    return {
        str(path.relative_to(root)): fingerprint(path)
        for path in root.rglob("*")
        if path.is_file() and not path.is_symlink()
        and not path.relative_to(root).parts[0] == "_collection-metadata"
        and not path.name.startswith(".kubeoptix-collection-")
    }


def artifact_inventory(root):
    """Measure the regular files and bytes persisted under a collection root."""
    root = root.resolve()
    inventory = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        if path.name.startswith(".kubeoptix-collection-"):
            continue
        relative = str(path.relative_to(root))
        inventory[relative] = path.stat().st_size
    return inventory


def artifact_category(relative_path):
    parts = Path(relative_path).parts
    if parts and parts[0] == "_collection-metadata":
        return "collection_metadata"
    if len(parts) > 1 and parts[0] == "_cluster":
        return "cluster_inventory"
    if len(parts) > 3 and parts[1] == "resources":
        if "packagemanifests.packages.operators.coreos.com" in parts:
            return "package_catalog"
        if parts[2] in (
            "capacity",
            "storage",
            "autoscaling",
            "network-isolation",
            "security-context",
            "log-sampling",
        ):
            return "specialized_inventory"
        if "events.events.k8s.io" in parts:
            return "duplicate_events"
    if len(parts) > 3 and parts[1] == "apps":
        return "namespace_application"
    if len(parts) > 2 and parts[1] == "resources":
        if "controllerrevisions.apps" in parts:
            return "excluded_scope"
        if "ingresses.networking.k8s.io" in parts:
            return "excluded_scope"
        if "buildconfigs.build.openshift.io" in parts:
            return "excluded_scope"
        if "builds.build.openshift.io" in parts:
            return "excluded_scope"
        if "imagestreams.image.openshift.io" in parts:
            return "excluded_scope"
        if "imagestreamtags.image.openshift.io" in parts:
            return "excluded_scope"
        if "imagetags.image.openshift.io" in parts:
            return "excluded_scope"
        if "roles.authorization.openshift.io" in parts:
            return "excluded_scope"
        if "rolebindings.authorization.openshift.io" in parts:
            return "excluded_scope"
        if "packagemanifests.packages.operators.coreos.com" in parts:
            return "package_catalog"
        if "events.events.k8s.io" in parts:
            return "duplicate_events"
        if len(parts) > 3 and parts[1] == "resources":
            return "namespace_resource"
    if parts and parts[0] == "worknodes":
        return "required_worknodes"
    return "other"


def measure_collection_reduction(before_root, after_root, required_paths=()):
    """Compare two deterministic collection fixtures and protect required artifacts."""
    before = artifact_inventory(before_root)
    after = artifact_inventory(after_root)
    before_paths = set(before)
    after_paths = set(after)
    removed = sorted(before_paths - after_paths)
    added = sorted(after_paths - before_paths)
    preserved = sorted(before_paths & after_paths)
    required = tuple(required_paths)
    lost_required = sorted(
        path for path in required
        if path not in after_paths
    )
    categories = {}
    for path in sorted(before_paths | after_paths):
        category = artifact_category(path)
        totals = categories.setdefault(category, {
            "before_files": 0,
            "before_bytes": 0,
            "after_files": 0,
            "after_bytes": 0,
            "removed_files": [],
            "preserved_files": [],
        })
        if path in before:
            totals["before_files"] += 1
            totals["before_bytes"] += before[path]
        if path in after:
            totals["after_files"] += 1
            totals["after_bytes"] += after[path]
        if path in removed:
            totals["removed_files"].append(path)
        elif path in preserved:
            totals["preserved_files"].append(path)
    before_bytes = sum(before.values())
    after_bytes = sum(after.values())
    return {
        "before": {"files": len(before), "bytes": before_bytes},
        "after": {"files": len(after), "bytes": after_bytes},
        "reduction": {
            "files": len(before) - len(after),
            "bytes": before_bytes - after_bytes,
            "files_percent": (100.0 * (len(before) - len(after)) / len(before)
                              if before else 0.0),
            "bytes_percent": (100.0 * (before_bytes - after_bytes) / before_bytes
                              if before_bytes else 0.0),
        },
        "removed": removed,
        "added": added,
        "preserved": preserved,
        "deduplicated": sorted(
            path for path in removed
            if artifact_category(path) in ("duplicate_events", "namespace_resource")
        ),
        "required": list(required),
        "lost_required": lost_required,
        "required_preserved": not lost_required,
        "categories": categories,
    }


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def source_status(result, named_object=False, previous_logs=False):
    if result.returncode:
        error = result.stderr.decode("utf-8", errors="replace")
        if re.search(r"\b(forbidden|unauthorized)\b", error, re.I):
            return "not_authorized"
        if previous_logs and re.search(
            r"previous terminated container .+ in pod .+ not found", error, re.I
        ):
            return "not_available"
        if named_object and re.search(r"\b(notfound|not found)\b", error, re.I):
            return "absent"
        if re.search(r"server (?:doesn't|does not) have a resource type", error, re.I):
            return "not_available"
        return "failed"
    if not result.stdout.strip():
        return "empty"
    try:
        payload = json.loads(result.stdout)
    except (ValueError, UnicodeDecodeError):
        return "collected"
    if payload == {} or payload == []:
        return "empty"
    if isinstance(payload, dict) and isinstance(payload.get("items"), list):
        return "collected" if payload["items"] else "empty"
    return "collected"


def proxy():
    args = sys.argv[1:]
    start = timestamp()
    result = subprocess.run([os.environ["HARVESTER_REAL_OC"], *args], capture_output=True)
    resource = args[1] if len(args) > 1 and not args[1].startswith("-") else None
    name = None
    if len(args) > 2 and args[0] == "get" and re.fullmatch(r"[a-z0-9][a-z0-9.-]*", args[2]):
        name = args[2]
    status = source_status(
        result, bool(name or (resource and "/" in resource)),
        bool(args and args[0] == "logs" and "--previous" in args),
    )
    if status == "not_authorized":
        sys.stderr.buffer.write(b"Forbidden or Unauthorized\n")
    else:
        sys.stdout.buffer.write(result.stdout)
        sys.stderr.buffer.write(result.stderr)
    if args and args[0] in ("get", "logs", "api-resources"):
        if resource and not re.fullmatch(r"[a-zA-Z0-9._/:-]+", resource):
            resource = None
        namespace = None
        for flag in ("-n", "--namespace"):
            if flag in args and args.index(flag) + 1 < len(args):
                value = args[args.index(flag) + 1]
                if re.fullmatch(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?", value):
                    namespace = value
        event = {
            "command": "oc " + args[0], "resource": resource,
            "name": name,
            "namespace": namespace, "collection_start": start,
            "collection_end": timestamp(), "status": status,
        }
        artifact_path = os.environ.get("HARVESTER_ARTIFACT_PATH")
        if artifact_path:
            root = Path(os.environ["HARVESTER_OUTPUT_ROOT"]).resolve()
            event["artifact_path"] = str(Path(artifact_path).resolve().relative_to(root))
        if "-o" in args and args.index("-o") + 1 < len(args):
            output_format = args[args.index("-o") + 1]
            event["output_format"] = output_format if output_format in ("json", "yaml", "name") else "other"
        if resource in ("resourcequotas", "limitranges") and status in ("empty", "collected"):
            event["configuration_status"] = "not_configured" if status == "empty" else "configured"
        with open(os.environ["HARVESTER_EVENT_FILE"], "a", encoding="utf-8") as stream:
            stream.write(json.dumps(event, separators=(",", ":")) + "\n")
    return result.returncode


def probe(command):
    result = subprocess.run(command, capture_output=True)
    return result, source_status(result)


def artifact_identity(path):
    parts = Path(path).parts
    if len(parts) == 5 and parts[1] == "apps" and parts[4].endswith(".yaml"):
        namespace, _, _, kind, name = parts
        origin = "apps"
    elif len(parts) == 4 and parts[1] == "resources" and parts[3].endswith(".yaml"):
        namespace, _, kind, name = parts
        origin = "resources"
    else:
        return None
    aliases = {
        "deployments.apps": "deployments",
        "deploymentconfigs.apps.openshift.io": "deploymentconfigs",
        "statefulsets.apps": "statefulsets",
        "configmaps": "configmaps",
        "routes.route.openshift.io": "routes",
        "services": "services",
        "jobs.batch": "jobs",
        "replicasets.apps": "replicasets",
        "horizontalpodautoscalers.autoscaling": "hpa",
    }
    kind = aliases.get(kind, kind)
    return (namespace, kind, name[:-5]), origin


def api_version(path):
    if path.suffix != ".yaml":
        return None
    with path.open(encoding="utf-8", errors="replace") as stream:
        for _ in range(50):
            line = stream.readline()
            if not line:
                break
            match = re.fullmatch(r"apiVersion:\s*([a-zA-Z0-9./-]+)\s*", line)
            if match:
                return match.group(1)
    return None


def producer(path):
    parts = Path(path).parts
    collectors = {
        "capacity": "src/capacity_inventory.py",
        "storage": "src/storage_inventory.py",
        "autoscaling": "src/autoscaling_inventory.py",
        "network-isolation": "src/network_isolation.py",
        "security-context": "src/security_context.py",
        "rbac": "src/rbac_inventory.py",
        "quantum-metadata": "src/quantum_metadata.py",
        "certificates": "collectors/oc_collect_certificates.sh",
    }
    if len(parts) > 2 and parts[0] == "_cluster":
        return collectors.get(parts[1])
    if len(parts) > 3 and parts[1] == "resources":
        return collectors.get(parts[2], "collectors/oc_collect_namespace.sh")
    if parts[0] == "worknodes":
        return "collectors/oc_collect_worknodes.sh"
    if len(parts) > 1 and parts[1] == "apps":
        return "collectors/oc_collect_namespace.sh"
    return None


def deduplication(artifacts):
    grouped = {}
    for artifact in artifacts:
        identity = artifact_identity(artifact["path"])
        if identity:
            key, origin = identity
            grouped.setdefault(key, []).append((origin, artifact))
    conflicts = []
    for (namespace, kind, name), entries in sorted(grouped.items()):
        if len(entries) < 2:
            continue
        entries.sort(key=lambda entry: (entry[0] != "apps", entry[1]["path"]))
        conflicts.append({
            "namespace": namespace, "resource": kind, "name": name,
            "selected": entries[0][1]["path"],
            "origins": [{"path": item["path"], "sha256": item["sha256"]}
                        for _, item in entries],
            "conflict": len({item["sha256"] for _, item in entries}) > 1,
        })
    return conflicts


def deduplicate_collection_artifacts(root):
    """Remove producer copies that are redundant or non-canonical."""
    root = root.resolve()
    removed_events = []

    for event_dir in sorted(root.glob("*/resources/events.events.k8s.io")):
        try:
            event_dir.resolve().relative_to(root)
        except ValueError:
            continue
        if event_dir.is_symlink():
            event_dir.unlink()
        elif event_dir.is_dir():
            shutil.rmtree(event_dir)
        removed_events.append(str(event_dir.relative_to(root)))

    grouped = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        try:
            rel = str(path.relative_to(root))
            identity = artifact_identity(rel)
        except ValueError:
            continue
        if identity:
            key, origin = identity
            grouped.setdefault(key, []).append((origin, path))

    objects = []
    for (namespace, kind, name), entries in sorted(grouped.items()):
        app_entries = [(origin, path) for origin, path in entries if origin == "apps"]
        resource_entries = [(origin, path) for origin, path in entries if origin == "resources"]
        if not app_entries or not resource_entries:
            continue

        redundant = []
        for _, resource_path in resource_entries:
            resource_checksum = sha256(resource_path)
            for _, app_path in app_entries:
                if sha256(app_path) == resource_checksum:
                    redundant.append((app_path, resource_path))
                    break

        for app_path, resource_path in redundant:
            app_rel = str(app_path.relative_to(root))
            resource_rel = str(resource_path.relative_to(root))
            resource_path.unlink()
            objects.append({
                "namespace": namespace,
                "resource": kind,
                "name": name,
                "selected": app_rel,
                "origins": [
                    {"path": app_rel, "sha256": sha256(app_path)},
                    {"path": resource_rel, "sha256": sha256(app_path)},
                ],
                "conflict": False,
                "removed": [resource_rel],
            })

    return {"removed_events": removed_events, "objects": objects}


def merge_deduplication_reports(conflicts, removed):
    merged = {}
    for report in conflicts:
        key = (report["namespace"], report["resource"], report["name"])
        merged[key] = report
    for report in removed:
        key = (report["namespace"], report["resource"], report["name"])
        if key not in merged:
            merged[key] = report
    return [merged[key] for key in sorted(merged)]


def tls_probe_failed(root, artifacts):
    for artifact in artifacts:
        path = artifact.get("path")
        if not isinstance(path, str) or "/quantum-metadata/" not in path:
            continue
        evidence_path = root / path
        try:
            evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        summary = evidence.get("tls_probe_summary")
        if isinstance(summary, dict) and (
            summary.get("status") == "incomplete"
            or (isinstance(summary.get("failed"), int) and summary["failed"] > 0)
        ):
            return True
    return False


def collection_scope(command, artifacts):
    namespaces = []
    for flag in ("--namespaces", "--namespace", "-n"):
        if flag in command and command.index(flag) + 1 < len(command):
            namespaces = command[command.index(flag) + 1].split()
            break
    full_run = any(Path(argument).name in ("run-ocp.sh", "oc_collect_all_namespaces.sh")
                   for argument in command)
    if full_run and not namespaces:
        namespaces = ["default"]
    namespaces = [
        namespace for namespace in namespaces
        if len(namespace) <= 63
        and re.fullmatch(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?", namespace)
    ]
    expected = []
    for namespace in namespaces if full_run else ():
        for kind, filename in (
            ("capacity", "inventory.json"), ("network-isolation", "inventory.json"),
            ("autoscaling", "snapshot.json"), ("autoscaling", "history.json"),
            ("security-context", "inventory.json"), ("quantum-metadata", "evidence.json"),
        ):
            prefix = f"{namespace}/resources/{kind}/run-"
            if not any(a["path"].startswith(prefix) and a["path"].endswith("/" + filename)
                       for a in artifacts):
                expected.append({"namespace": namespace, "resource": kind,
                                 "status": "not_collected"})
    return {
        "namespaces": namespaces,
        "other_namespaces_workloads": "out_of_scope" if namespaces else "not_collected",
        "operator_evidence": ("configured" if "--evidence-dir" in command
                              or "--evidence-file" in command else "not_configured"),
        "expected_artifacts": expected,
    }


def classify_collection_status(
    exit_code: int,
    events: list[dict[str, Any]],
    scope: dict[str, Any],
) -> tuple[str, list[str]]:
    reasons = []
    if exit_code not in (0, 2):
        reasons.append("exit_code_failed")
    elif exit_code == 2:
        reasons.append("exit_code_incomplete")
    if scope.get("tls_probe_failed"):
        if "tls_probe_failed" not in reasons:
            reasons.append("tls_probe_failed")

    for event in events:
        status = event["status"]
        if status == "failed":
            if "source_failed" not in reasons:
                reasons.append("source_failed")
        elif status == "not_authorized":
            if "source_not_authorized" not in reasons:
                reasons.append("source_not_authorized")
        elif status == "not_available" and event["command"] == "oc logs":
            if "previous_logs_not_available" not in reasons:
                reasons.append("previous_logs_not_available")

    if any(item["status"] == "not_collected"
           for item in scope["expected_artifacts"]):
        reasons.append("missing_expected_artifacts")

    if reasons and exit_code not in (0, 2):
        return "failed", reasons
    if reasons:
        return "incomplete", reasons
    return "collected", []


def run_collection(root, command):
    root.mkdir(parents=True, exist_ok=True)
    before = files(root)
    start = timestamp()
    real_oc = os.environ.get("HARVESTER_REAL_OC")
    if not real_oc:
        import shutil
        real_oc = shutil.which("oc")
    if not real_oc:
        raise RuntimeError("oc not found")
    real_oc = str(Path(real_oc).resolve())
    identifier, identifier_status = probe(
        [real_oc, "get", "namespace", "kube-system", "-o", "jsonpath={.metadata.uid}"]
    )
    cluster_id = identifier.stdout.decode("utf-8", errors="replace").strip()
    if not re.fullmatch(r"[a-zA-Z0-9-]{1,128}", cluster_id):
        cluster_id = None
        if identifier_status == "collected":
            identifier_status = "failed"
    version, version_status = probe([real_oc, "version", "--client", "-o", "json"])
    client_version = None
    if version_status == "collected":
        try:
            info = json.loads(version.stdout)
            client_version = info.get("clientVersion")
            if isinstance(client_version, dict):
                client_version = client_version.get("gitVersion")
            if not isinstance(client_version, str) or not re.fullmatch(
                r"[a-zA-Z0-9.+_-]{1,128}", client_version
            ):
                client_version = None
                version_status = "failed"
            elif client_version.lower() in ("unknown", "unknown-version"):
                client_version = None
                version_status = "not_available"
        except (ValueError, UnicodeDecodeError, AttributeError):
            version_status = "failed"

    with tempfile.TemporaryDirectory(prefix="harvester-metadata-") as directory:
        journal = Path(directory) / "events.jsonl"
        journal.touch(mode=0o600)
        env = os.environ.copy()
        env.update({
            "HARVESTER_METADATA_ACTIVE": "1",
            "HARVESTER_REAL_OC": real_oc,
            "HARVESTER_EVENT_FILE": str(journal),
            "HARVESTER_OUTPUT_ROOT": str(root.resolve()),
            "HARVESTER_SNAPSHOT_FILE": str(Path(directory) / "snapshot.json"),
            "PATH": str(Path(__file__).parent / "metadata-bin") + os.pathsep + env["PATH"],
        })
        result = subprocess.run(command, env=env, check=False)
        events = [json.loads(line) for line in journal.read_text(encoding="utf-8").splitlines()]
        snapshot = Path(env["HARVESTER_SNAPSHOT_FILE"])
        if snapshot.exists():
            before = {path: tuple(value) for path, value in json.loads(
                snapshot.read_text(encoding="utf-8")
            ).items()}

    end = timestamp()
    producer_deduplication = deduplicate_collection_artifacts(root)
    after = files(root)
    expires = (datetime.fromisoformat(end.replace("Z", "+00:00")) + timedelta(hours=24))
    expires_at = expires.isoformat(timespec="microseconds").replace("+00:00", "Z")
    artifact_sources = {
        event["artifact_path"]: index for index, event in enumerate(events)
        if "artifact_path" in event
    }
    artifacts = []
    for path in sorted(after):
        if before.get(path) == after[path]:
            continue
        parts = Path(path).parts
        namespace = None if parts[0] in ("_cluster", "worknodes") else parts[0]
        source_index = artifact_sources.get(path)
        artifact_start = events[source_index]["collection_start"] if source_index is not None else start
        artifact_end = events[source_index]["collection_end"] if source_index is not None else end
        artifact_expires = datetime.fromisoformat(artifact_end.replace("Z", "+00:00")) + timedelta(hours=24)
        checksum = sha256(root / path)
        if fingerprint(root / path) != after[path]:
            raise RuntimeError(f"artifact changed while recording metadata: {path}")
        artifacts.append({
            "path": path, "namespace": namespace, "sha256": checksum,
            "collection_start": artifact_start, "collection_end": artifact_end,
            "collected_at": artifact_end, "timezone": "UTC", "cluster_id": cluster_id,
            "source": ("OpenShift API via oc" if source_index is not None
                       else "Harvester derived artifact"),
            "source_event": source_index,
            "producer": producer(path),
            "client_version": client_version, "api_version": api_version(root / path),
            "freshness": {
                "observed_at": artifact_end,
                "expires_at": artifact_expires.isoformat(timespec="microseconds").replace("+00:00", "Z"),
            },
            "collection_status": (events[source_index]["status"] if source_index is not None
                                  else "unknown"),
        })
    scope = collection_scope(command, artifacts)
    scope["tls_probe_failed"] = tls_probe_failed(root, artifacts)
    run_status, status_reasons = classify_collection_status(
        result.returncode,
        events,
        scope,
    )
    run_id = uuid.uuid4().hex
    manifest = {
        "schema_version": 1, "run_id": run_id, "collected_at": end,
        "collection_start": start, "collection_end": end, "timezone": "UTC",
        "cluster_id": cluster_id, "cluster_id_status": identifier_status,
        "cluster_id_source": "namespace/kube-system metadata.uid",
        "client_version": client_version, "client_version_status": version_status,
        "freshness": {"observed_at": end, "expires_at": expires_at},
        "collection_status": run_status,
        "collection_status_reasons": status_reasons,
        "exit_code": result.returncode,
        "sources": events, "artifacts": artifacts,
        "scope": scope,
        "deduplication": {"precedence": ["apps", "resources"],
                          "objects": merge_deduplication_reports(
                              deduplication(artifacts),
                              producer_deduplication["objects"],
                          ),
                          "removed_events": producer_deduplication["removed_events"]},
    }
    manifest_dir = root / "_collection-metadata" / ("run-" + run_id)
    manifest_dir.mkdir(parents=True)
    (manifest_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    try:
        retention = apply_artifact_retention(
            root,
            manifest_dir / "manifest.json",
            now=datetime.fromisoformat(end.replace("Z", "+00:00")),
        )
        print(
            "[INFO] Artifact retention: "
            f"{len(retention['deleted'])} expired artifact(s) removed",
            file=sys.stderr,
            flush=True,
        )
    except (OSError, RuntimeError) as exc:
        raise RuntimeError(f"artifact retention failed: {exc}") from exc
    print(f"[INFO] Collection metadata: {manifest_dir / 'manifest.json'}", file=sys.stderr, flush=True)
    return result.returncode


def standalone():
    if os.environ.get("HARVESTER_METADATA_ACTIVE") == "1" or any(
        arg in ("-h", "--help") for arg in sys.argv[1:]
    ):
        return None
    try:
        return run_collection(output_dir(sys.argv, Path("/app/data/assessment")),
                              [sys.executable, *sys.argv])
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"ERROR: Collection metadata failed: {exc}", file=sys.stderr)
        return 1


def output_dir(command, default):
    for flag in ("-o", "--output-dir"):
        if flag in command:
            index = command.index(flag)
            if index + 1 < len(command) and command[index + 1]:
                return Path(command[index + 1])
    for argument in command:
        if argument.startswith("--output-dir="):
            return Path(argument.partition("=")[2])
    return default


def main():
    if os.environ.get("HARVESTER_OC_PROXY") == "1":
        return proxy()
    if sys.argv[1:] == ["--snapshot"]:
        root = Path("/app/data/assessment")
        Path(os.environ["HARVESTER_SNAPSHOT_FILE"]).write_text(
            json.dumps(files(root)), encoding="utf-8"
        )
        return 0
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--entrypoint", choices=("fixed", "certificates", "worknodes"))
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        parser.error("collection command required")
    if args.entrypoint:
        default = Path(".") if args.entrypoint == "worknodes" else Path("/app/data/assessment")
        root = default if args.entrypoint == "fixed" else output_dir(command, default)
    elif args.output_dir:
        root = args.output_dir
    else:
        parser.error("--output-dir or --entrypoint is required")
    try:
        return run_collection(root, command)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"ERROR: Collection metadata failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
