#!/usr/bin/env python3
"""Collect namespace quota, limit range, and admitted pod resource values."""

import argparse
from datetime import datetime, timezone
import json
import re
import subprocess
import sys
import uuid
from pathlib import Path


DEFAULT_OUTPUT_DIR = Path("/app/data/assessment")
RESOURCE_KINDS = (
    ("ResourceQuota", "resourcequotas"),
    ("LimitRange", "limitranges"),
    ("Pod", "pods"),
)
KIND_BY_RESOURCE = {resource: kind for kind, resource in RESOURCE_KINDS}


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def list_resources(resource, namespace):
    result = subprocess.run(
        ["oc", "get", resource, "-n", namespace, "-o", "json"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        detail = (
            "Forbidden or Unauthorized"
            if re.search(r"\b(forbidden|unauthorized)\b", result.stderr, re.IGNORECASE)
            else f"exit status {result.returncode}"
        )
        raise RuntimeError(f"Could not read {resource} in namespace {namespace}: {detail}")

    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON returned for {resource}: {exc}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
        raise ValueError(f"Invalid {resource} response: expected an items array")

    items = payload["items"]
    for item in items:
        if not isinstance(item, dict):
            raise ValueError(f"Invalid item in {resource} response")
        metadata = item.get("metadata")
        if not isinstance(metadata, dict) or not isinstance(metadata.get("name"), str):
            raise ValueError(f"Invalid metadata in {resource} response")

    return items, {
        "kind": KIND_BY_RESOURCE[resource],
        "resource": resource,
        "namespace": namespace,
        "observed_at": utc_now(),
        "item_count": len(items),
    }


def object_source(item, resource, namespace, observed_at):
    metadata = item["metadata"]
    return {
        "kind": item.get("kind") or KIND_BY_RESOURCE[resource],
        "resource": resource,
        "namespace": namespace,
        "object_namespace": metadata.get("namespace"),
        "api_version": item.get("apiVersion"),
        "resource_version": metadata.get("resourceVersion"),
        "created_at": metadata.get("creationTimestamp"),
        "observed_at": observed_at,
    }


def require_mapping(value, description):
    if not isinstance(value, dict):
        raise ValueError(f"Invalid {description}: expected an object")
    return value


def quota_item(item, namespace, observed_at):
    spec = require_mapping(item.get("spec"), "ResourceQuota spec")
    status = require_mapping(item.get("status"), "ResourceQuota status")
    return {
        "name": item["metadata"]["name"],
        "source": object_source(item, "resourcequotas", namespace, observed_at),
        "spec": spec,
        "status": status,
    }


def limit_range_item(item, namespace, observed_at):
    spec = require_mapping(item.get("spec"), "LimitRange spec")
    return {
        "name": item["metadata"]["name"],
        "source": object_source(item, "limitranges", namespace, observed_at),
        "spec": spec,
    }


def admitted_pod_item(item, namespace, observed_at):
    spec = require_mapping(item.get("spec"), "Pod spec")
    containers = []
    for field, container_type in (
        ("containers", "container"),
        ("initContainers", "initContainer"),
        ("ephemeralContainers", "ephemeralContainer"),
    ):
        values = spec.get(field, [])
        if not isinstance(values, list):
            raise ValueError(f"Invalid Pod spec.{field}: expected an array")
        for container in values:
            if not isinstance(container, dict) or not isinstance(container.get("name"), str):
                raise ValueError(f"Invalid container in Pod spec.{field}")
            resources = require_mapping(container.get("resources", {}), "container resources")
            requests = require_mapping(resources.get("requests", {}), "container requests")
            limits = require_mapping(resources.get("limits", {}), "container limits")
            containers.append({
                "name": container["name"],
                "type": container_type,
                "requests": requests,
                "limits": limits,
            })

    return {
        "name": item["metadata"]["name"],
        "observation_stage": "after_admission",
        "source": {
            **object_source(item, "pods", namespace, observed_at),
            "path": "spec.*Containers[].resources",
        },
        "containers": containers,
    }


def collect_inventory(namespace):
    collected = {}
    sources = []
    for _, resource in RESOURCE_KINDS:
        items, source = list_resources(resource, namespace)
        sources.append(source)
        collected[resource] = (items, source["observed_at"])

    quotas, quotas_observed_at = collected["resourcequotas"]
    limit_ranges, limit_ranges_observed_at = collected["limitranges"]
    pods, pods_observed_at = collected["pods"]
    return {
        "schema_version": 1,
        "namespace": namespace,
        "collected_at": utc_now(),
        "sources": sources,
        "resource_quotas": {
            "status": "configured" if quotas else "not_configured",
            "items": [
                quota_item(item, namespace, quotas_observed_at) for item in quotas
            ],
        },
        "limit_ranges": {
            "status": "configured" if limit_ranges else "not_configured",
            "items": [
                limit_range_item(item, namespace, limit_ranges_observed_at)
                for item in limit_ranges
            ],
        },
        "admitted_pod_resources": [
            admitted_pod_item(item, namespace, pods_observed_at) for item in pods
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-n", "--namespace", required=True)
    parser.add_argument("-o", "--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", args.namespace):
        parser.error("invalid namespace")

    try:
        report = collect_inventory(args.namespace)
        run_dir = (
            args.output_dir / args.namespace / "resources" / "capacity"
            / f"run-{uuid.uuid4().hex}"
        )
        run_dir.mkdir(parents=True, exist_ok=False)
        report_path = run_dir / "inventory.json"
        report_path.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(f"[INFO] Capacity inventory collected in: {report_path}")
    return 0


if __name__ == "__main__":
    if __package__:
        from .collection_metadata import standalone
    else:
        from collection_metadata import standalone
    status = standalone()
    raise SystemExit(main() if status is None else status)
