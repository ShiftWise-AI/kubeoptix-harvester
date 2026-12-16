#!/usr/bin/env python3
"""Run a collection and record a sanitized, per-artifact provenance manifest."""

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import uuid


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
    }


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def source_status(result, named_object=False):
    if result.returncode:
        error = result.stderr.decode("utf-8", errors="replace")
        if re.search(r"\b(forbidden|unauthorized)\b", error, re.I):
            return "not_authorized"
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
    status = source_status(result, bool(name or (resource and "/" in resource)))
    if status == "not_authorized":
        sys.stderr.buffer.write(b"Forbidden or Unauthorized\n")
    else:
        sys.stdout.buffer.write(result.stdout)
        sys.stderr.buffer.write(result.stderr)
    if args and args[0] in ("get", "logs", "api-resources"):
        if resource and not re.fullmatch(r"[a-zA-Z0-9._/-]+", resource):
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


def artifact_source(path, events):
    parts = Path(path).parts
    identity = artifact_identity(path)
    if identity:
        (namespace, kind, name), origin = identity
        aliases = {
            "deployments": ("deployment", "deployments"),
            "deploymentconfigs": ("deploymentconfig", "deploymentconfigs"),
            "statefulsets": ("statefulset", "statefulsets"),
            "configmaps": ("configmap", "configmaps"),
            "routes": ("route", "routes"),
            "services": ("service", "services"),
            "jobs": ("job", "jobs"),
            "replicasets": ("replicaset", "replicasets"),
            "hpa": ("hpa", "horizontalpodautoscaler", "horizontalpodautoscalers"),
        }
        kinds = aliases.get(kind, (kind.split(".")[0],))
        matches = []
        for index in range(len(events) - 1, -1, -1):
            event = events[index]
            resource, separator, item = (event["resource"] or "").partition("/")
            if (separator and item == name and resource.split(".")[0] in kinds
                    and event["namespace"] == namespace and event["command"] == "oc get"):
                matches.append(index)
        if matches:
            return matches[1] if origin == "resources" and len(matches) > 1 else matches[0]
    if len(parts) == 5 and parts[1] == "apps" and parts[3] == "pod-logs":
        for index in range(len(events) - 1, -1, -1):
            event = events[index]
            if (event["command"] == "oc logs" and event["namespace"] == parts[0]
                    and event["resource"] == Path(parts[4]).stem):
                return index
    if len(parts) == 2 and parts[0] == "worknodes" and parts[1].endswith(".yaml"):
        for index in range(len(events) - 1, -1, -1):
            event = events[index]
            if (event["command"] == "oc get" and event["resource"] == "node"
                    and event["name"] == Path(parts[1]).stem):
                return index
    return None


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
    after = files(root)
    expires = (datetime.fromisoformat(end.replace("Z", "+00:00")) + timedelta(hours=24))
    expires_at = expires.isoformat(timespec="microseconds").replace("+00:00", "Z")
    incomplete = result.returncode != 0 or any(
        event["status"] in ("failed", "not_authorized") for event in events
    )
    run_status = "failed" if result.returncode not in (0, 2) else (
        "incomplete" if incomplete else "collected"
    )
    artifacts = []
    for path in sorted(after):
        if before.get(path) == after[path]:
            continue
        parts = Path(path).parts
        namespace = None if parts[0] in ("_cluster", "worknodes") else parts[0]
        source_index = artifact_source(path, events)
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
                                  else "collected" if not incomplete else "incomplete"),
        })
    run_id = uuid.uuid4().hex
    manifest = {
        "schema_version": 1, "run_id": run_id, "collected_at": end,
        "collection_start": start, "collection_end": end, "timezone": "UTC",
        "cluster_id": cluster_id, "cluster_id_status": identifier_status,
        "cluster_id_source": "namespace/kube-system metadata.uid",
        "client_version": client_version, "client_version_status": version_status,
        "freshness": {"observed_at": end, "expires_at": expires_at},
        "collection_status": run_status,
        "exit_code": result.returncode,
        "sources": events, "artifacts": artifacts,
        "scope": collection_scope(command, artifacts),
        "deduplication": {"precedence": ["apps", "resources"],
                          "objects": deduplication(artifacts)},
    }
    manifest_dir = root / "_collection-metadata" / ("run-" + run_id)
    manifest_dir.mkdir(parents=True)
    (manifest_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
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
