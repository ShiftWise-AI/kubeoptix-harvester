#!/usr/bin/env python3
"""Collect autoscaling, disruption budget, and workload correlation evidence."""

import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import subprocess
import sys
import uuid


RESOURCES = (
    ("hpas", "horizontalpodautoscalers.v2.autoscaling", False),
    ("pdbs", "poddisruptionbudgets.policy", False),
    ("vpas", "verticalpodautoscalers.autoscaling.k8s.io", True),
    ("deployments", "deployments.apps", False),
    ("statefulsets", "statefulsets.apps", False),
    ("replicasets", "replicasets.apps", False),
    ("replicationcontrollers", "replicationcontrollers", False),
    ("deploymentconfigs", "deploymentconfigs.apps.openshift.io", True),
    ("pods", "pods", False),
)


def now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def freshness(observed_at):
    expires = datetime.fromisoformat(observed_at.replace("Z", "+00:00")) + timedelta(hours=24)
    return {"observed_at": observed_at, "expires_at": expires.isoformat(
        timespec="microseconds").replace("+00:00", "Z")}


def evidence(item, observed_at, resource_type):
    metadata = item.get("metadata")
    if not isinstance(metadata, dict) or not isinstance(metadata.get("name"), str):
        raise ValueError("object has no metadata.name")
    selected_metadata = {
        key: metadata[key] for key in (
            "name", "namespace", "uid", "resourceVersion", "creationTimestamp",
            "labels", "ownerReferences",
        ) if key in metadata
    }
    result = {
        "apiVersion": item.get("apiVersion"), "kind": item.get("kind"),
        "metadata": selected_metadata, "observed_at": observed_at,
        "freshness": freshness(observed_at),
    }
    if resource_type != "pods":
        for field in ("spec", "status"):
            value = item.get(field)
            if value is not None and not isinstance(value, dict):
                raise ValueError(f"invalid {field}: expected an object")
            if field == "spec" and value is not None and resource_type not in ("hpas", "pdbs", "vpas"):
                value = {key: value[key] for key in ("replicas", "selector") if key in value}
            result[field] = value
    return result


def read_list(resource, namespace, optional=False, resource_type=""):
    result = subprocess.run(
        ["oc", "get", resource, "-n", namespace, "-o", "json"],
        capture_output=True, text=True, check=False,
    )
    observed_at = now()
    source = {"resource": resource, "namespace": namespace, "observed_at": observed_at}
    if result.returncode:
        if re.search(r"\b(forbidden|unauthorized)\b", result.stderr, re.IGNORECASE):
            status, error = "not_authorized", "Forbidden or Unauthorized"
        elif optional and re.search(
            r"server (?:doesn't|does not) have a resource type", result.stderr, re.IGNORECASE
        ):
            status, error = "not_available", "API resource not available"
        else:
            status, error = "failed", f"oc exited with status {result.returncode}"
        return {**source, "status": status, "items": None, "error": error}
    try:
        payload = json.loads(result.stdout)
        if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
            raise ValueError("expected an items array")
        if any(not isinstance(item, dict) for item in payload["items"]):
            raise ValueError("expected objects in items array")
        items = [evidence(item, observed_at, resource_type) for item in payload["items"]]
    except ValueError as exc:
        return {**source, "status": "failed", "items": None, "error": str(exc)}
    return {**source, "status": "collected" if items else "empty", "items": items}


def collect_inventory(namespace, run_id):
    resources = {
        key: read_list(resource, namespace, optional, key)
        for key, resource, optional in RESOURCES
    }
    collected_at = now()
    snapshot = {
        "schema_version": 1, "run_id": run_id, "namespace": namespace,
        "collected_at": collected_at, "resources": resources,
    }
    hpas = resources["hpas"]
    history = {
        "schema_version": 1, "run_id": run_id, "namespace": namespace,
        "collected_at": collected_at, "source": hpas["resource"],
        "status": hpas["status"], "observations": None,
    }
    if hpas["items"] is not None:
        history["observations"] = [{
            "apiVersion": hpa["apiVersion"], "kind": hpa["kind"],
            "metadata": hpa["metadata"], "observed_at": hpa["observed_at"],
            "freshness": hpa["freshness"],
            "scaleTargetRef": (hpa["spec"] or {}).get("scaleTargetRef"),
            "status": hpa["status"],
        } for hpa in hpas["items"]]
    incomplete = any(value["status"] in ("failed", "not_authorized")
                     for value in resources.values())
    return snapshot, history, incomplete


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-n", "--namespace", required=True)
    parser.add_argument("-o", "--output-dir", type=Path, default=Path("/app/data/assessment"))
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", args.namespace):
        parser.error("invalid namespace")
    try:
        run_id = uuid.uuid4().hex
        snapshot, history, incomplete = collect_inventory(args.namespace, run_id)
        run_dir = args.output_dir / args.namespace / "resources" / "autoscaling" / f"run-{run_id}"
        run_dir.mkdir(parents=True, exist_ok=False)
        for name, data in (("snapshot.json", snapshot), ("history.json", history)):
            (run_dir / name).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n",
                                        encoding="utf-8")
    except OSError as exc:
        print(f"ERROR: Autoscaling collection failed: {exc}", file=sys.stderr)
        return 1
    if incomplete:
        print("ERROR: Autoscaling collection incomplete; see snapshot statuses", file=sys.stderr)
        return 2
    print(f"[INFO] Autoscaling inventory collected for namespace: {args.namespace}")
    return 0


if __name__ == "__main__":
    if __package__:
        from .collection_metadata import standalone
    else:
        from collection_metadata import standalone
    status = standalone()
    raise SystemExit(main() if status is None else status)
