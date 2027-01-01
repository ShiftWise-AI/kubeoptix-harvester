#!/usr/bin/env python3
"""Collect sanitized PVC/PV, CSI, attachment, and recovery metadata."""

import argparse
from datetime import datetime, timezone
import json
import re
import subprocess
import sys
import uuid
from pathlib import Path


DEFAULT_OUTPUT_DIR = Path("/app/data/assessment")
NAMESPACED = (
    ("persistentvolumeclaims", False),
    ("pods", False),
    ("volumesnapshots.snapshot.storage.k8s.io", True),
    ("backups.velero.io", True),
    ("restores.velero.io", True),
)
CLUSTER = (
    ("persistentvolumes", False),
    ("storageclasses.storage.k8s.io", False),
    ("volumeattachments.storage.k8s.io", False),
    ("csidrivers.storage.k8s.io", False),
    ("volumesnapshotcontents.snapshot.storage.k8s.io", True),
)


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def read_resources(resource, namespace=None, optional=False):
    command = ["oc", "get", resource]
    if namespace:
        command.extend(["-n", namespace])
    command.extend(["-o", "json"])
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    observed_at = utc_now()
    if result.returncode:
        if optional and re.search(
            r"\b(not found|notfound|no matches for kind|the server doesn.t have a resource type)\b",
            result.stderr,
            re.IGNORECASE,
        ):
            status = "not_available"
        elif optional and re.search(r"\b(forbidden|unauthorized)\b", result.stderr, re.IGNORECASE):
            status = "not_authorized"
        elif optional:
            status = "error"
        else:
            detail = (
                "Forbidden or Unauthorized"
                if re.search(r"\b(forbidden|unauthorized)\b", result.stderr, re.IGNORECASE)
                else f"exit status {result.returncode}"
            )
            raise RuntimeError(f"Could not read {resource}: {detail}")
        return None, {
            "resource": resource, "namespace": namespace, "status": status,
            "observed_at": observed_at, "item_count": None,
        }

    try:
        items = json.loads(result.stdout).get("items")
    except (json.JSONDecodeError, AttributeError):
        items = None
    if not isinstance(items, list):
        if optional:
            return None, {
                "resource": resource, "namespace": namespace, "status": "error",
                "observed_at": observed_at, "item_count": None,
            }
        raise ValueError(f"Invalid {resource} response: expected an items array")
    for item in items:
        metadata = item.get("metadata") if isinstance(item, dict) else None
        if not isinstance(metadata, dict) or not isinstance(metadata.get("name"), str):
            raise ValueError(f"Invalid item in {resource} response")
    return items, {
        "resource": resource, "namespace": namespace,
        "status": "collected" if items else "empty",
        "observed_at": observed_at, "item_count": len(items),
    }


def zone_values(terms):
    zones = {}
    for term in terms or []:
        for expression in term.get("matchExpressions", []):
            key = expression.get("key", "")
            values = expression.get("values", [])
            if "zone" in key.lower() and isinstance(values, list):
                zones.setdefault(key, set()).update(v for v in values if isinstance(v, str))
    return {key: sorted(values) for key, values in sorted(zones.items())}


def pv_zones(spec):
    affinity = spec.get("nodeAffinity", {})
    required = affinity.get("required", {}) if isinstance(affinity, dict) else {}
    zones = zone_values(required.get("nodeSelectorTerms", []))
    if zones:
        return zones
    csi_attributes = spec.get("csi", {}).get("volumeAttributes", {})
    if isinstance(csi_attributes, dict):
        return {
            key: [value] for key, value in sorted(csi_attributes.items())
            if "zone" in key.lower() and isinstance(value, str)
        }
    return {}


def storage_class_zones(storage_class):
    zones = {}
    for topology in storage_class.get("allowedTopologies", []):
        for expression in topology.get("matchLabelExpressions", []):
            key = expression.get("key", "")
            values = expression.get("values", [])
            if "zone" in key.lower() and isinstance(values, list):
                zones.setdefault(key, set()).update(v for v in values if isinstance(v, str))
    return {key: sorted(values) for key, values in sorted(zones.items())}


def safe_attachment(item):
    spec = item.get("spec", {})
    status = item.get("status", {})
    return {
        "name": item["metadata"]["name"],
        "attacher": spec.get("attacher"),
        "node_name": spec.get("nodeName"),
        "attached": status.get("attached"),
        "attach_error_present": bool(status.get("attachError")),
        "detach_error_present": bool(status.get("detachError")),
    }


def safe_snapshot(item):
    spec = item.get("spec", {})
    status = item.get("status", {})
    return {
        "name": item["metadata"]["name"],
        "created_at": item["metadata"].get("creationTimestamp"),
        "source_pvc": spec.get("source", {}).get("persistentVolumeClaimName"),
        "snapshot_class": spec.get("volumeSnapshotClassName"),
        "ready_to_use": status.get("readyToUse"),
        "restore_size": status.get("restoreSize"),
        "content_name": status.get("boundVolumeSnapshotContentName"),
        "error_present": bool(status.get("error")),
    }


def safe_velero(item):
    status = item.get("status", {})
    return {
        "name": item["metadata"]["name"],
        "created_at": item["metadata"].get("creationTimestamp"),
        "phase": status.get("phase"),
        "started_at": status.get("startTimestamp"),
        "completed_at": status.get("completionTimestamp"),
        "expiration": status.get("expiration"),
    }


def collect_inventory(namespace):
    resources, sources = {}, []
    for resource, optional in NAMESPACED:
        resources[resource], source = read_resources(resource, namespace, optional)
        sources.append(source)
    for resource, optional in CLUSTER:
        resources[resource], source = read_resources(resource, optional=optional)
        sources.append(source)

    pv_by_name = {
        pv["metadata"]["name"]: pv for pv in resources["persistentvolumes"]
    }
    classes_by_name = {
        item["metadata"]["name"]: item
        for item in resources["storageclasses.storage.k8s.io"]
    }
    attachments_by_pv = {}
    for attachment in resources["volumeattachments.storage.k8s.io"]:
        pv_name = attachment.get("spec", {}).get("source", {}).get("persistentVolumeName")
        if pv_name:
            attachments_by_pv.setdefault(pv_name, []).append(safe_attachment(attachment))

    pods_by_claim = {}
    for pod in resources["pods"]:
        spec = pod.get("spec", {})
        for volume in spec.get("volumes", []):
            claim_name = volume.get("persistentVolumeClaim", {}).get("claimName")
            if claim_name:
                pods_by_claim.setdefault(claim_name, []).append({
                    "pod_name": pod["metadata"]["name"],
                    "node_name": spec.get("nodeName"),
                    "phase": pod.get("status", {}).get("phase"),
                })

    claims, relevant_pvs = [], {}
    for pv in resources["persistentvolumes"]:
        claim_ref = pv.get("spec", {}).get("claimRef", {})
        if claim_ref.get("namespace") == namespace:
            relevant_pvs[pv["metadata"]["name"]] = pv

    for pvc in resources["persistentvolumeclaims"]:
        name = pvc["metadata"]["name"]
        spec, status = pvc.get("spec", {}), pvc.get("status", {})
        pv_name = spec.get("volumeName")
        pv = pv_by_name.get(pv_name)
        claim_ref = pv.get("spec", {}).get("claimRef", {}) if pv else {}
        phase = status.get("phase")
        if phase == "Pending" and pv is None:
            correlation, mismatch_reason = "pending", None
        elif (
            phase == "Bound" and pv is not None
            and claim_ref.get("namespace") == namespace
            and claim_ref.get("name") == name
        ):
            correlation, mismatch_reason = "bound", None
            relevant_pvs[pv_name] = pv
        else:
            correlation = "mismatch"
            mismatch_reason = (
                "bound_volume_not_found" if pv_name and pv is None
                else "claim_reference_mismatch" if pv is not None
                else "bound_volume_missing" if phase == "Bound"
                else "unresolved_claim_state"
            )
            if pv is not None:
                relevant_pvs[pv_name] = pv

        pv_spec = pv.get("spec", {}) if pv else {}
        storage_class_name = spec.get("storageClassName")
        storage_class = classes_by_name.get(storage_class_name, {})
        zones = pv_zones(pv_spec) or storage_class_zones(storage_class)
        pod_nodes = sorted(
            pods_by_claim.get(name, []),
            key=lambda item: (item["pod_name"], item["node_name"] or ""),
        )
        claims.append({
            "name": name,
            "namespace": namespace,
            "phase": phase,
            "correlation_status": correlation,
            "mismatch_reason": mismatch_reason,
            "access_modes": spec.get("accessModes", []),
            "requested_capacity": spec.get("resources", {}).get("requests", {}).get("storage"),
            "reported_capacity": status.get("capacity", {}).get("storage"),
            "storage_class": storage_class_name,
            "volume_name": pv_name,
            "csi_driver": pv_spec.get("csi", {}).get("driver"),
            "volume_handle_present": bool(pv_spec.get("csi", {}).get("volumeHandle")),
            "topology_zones": zones,
            "node_publish": {
                "status": "pod_node_observed" if pod_nodes else "not_observed",
                "pod_nodes": pod_nodes,
            },
            "attachments": attachments_by_pv.get(pv_name, []),
            "metrics": {
                "usage_bytes": None,
                "iops_read": None,
                "iops_write": None,
                "latency_ms": None,
                "throughput_bytes_per_second": None,
                "status": "not_available",
            },
        })

    pv_items, class_names, driver_names = [], set(), set()
    for name, pv in sorted(relevant_pvs.items()):
        spec = pv.get("spec", {})
        claim_ref = spec.get("claimRef", {})
        storage_class_name = spec.get("storageClassName")
        storage_class = classes_by_name.get(storage_class_name, {})
        driver = spec.get("csi", {}).get("driver")
        if storage_class_name:
            class_names.add(storage_class_name)
        if driver:
            driver_names.add(driver)
        pv_items.append({
            "name": name,
            "phase": pv.get("status", {}).get("phase"),
            "claim": {
                "namespace": claim_ref.get("namespace"),
                "name": claim_ref.get("name"),
            } if claim_ref else None,
            "correlation_status": (
                "bound" if any(
                    item["name"] == claim_ref.get("name")
                    and item["correlation_status"] == "bound" for item in claims
                ) else "mismatch"
            ),
            "capacity": spec.get("capacity", {}).get("storage"),
            "access_modes": spec.get("accessModes", []),
            "storage_class": storage_class_name,
            "storage_class_provisioner": storage_class.get("provisioner"),
            "reclaim_policy": spec.get("persistentVolumeReclaimPolicy"),
            "csi_driver": driver,
            "volume_handle_present": bool(spec.get("csi", {}).get("volumeHandle")),
            "topology_zones": pv_zones(spec),
            "attachments": attachments_by_pv.get(name, []),
        })
    class_names.update(item["storage_class"] for item in claims if item["storage_class"])

    storage_classes = []
    for name in sorted(class_names):
        item = classes_by_name.get(name)
        if not item:
            continue
        storage_classes.append({
            "name": name,
            "provisioner": item.get("provisioner"),
            "reclaim_policy": item.get("reclaimPolicy"),
            "volume_binding_mode": item.get("volumeBindingMode"),
            "allow_volume_expansion": item.get("allowVolumeExpansion"),
            "parameters_present": bool(item.get("parameters")),
            "topology_zones": storage_class_zones(item),
        })

    snapshots = resources["volumesnapshots.snapshot.storage.k8s.io"]
    snapshot_content_names = {
        item.get("status", {}).get("boundVolumeSnapshotContentName")
        for item in snapshots or []
    }
    snapshot_contents = []
    for item in resources["volumesnapshotcontents.snapshot.storage.k8s.io"] or []:
        if item["metadata"]["name"] not in snapshot_content_names:
            continue
        source = item.get("spec", {}).get("source", {})
        snapshot_contents.append({
            "name": item["metadata"]["name"],
            "driver": item.get("spec", {}).get("driver"),
            "deletion_policy": item.get("spec", {}).get("deletionPolicy"),
            "volume_handle_present": bool(source.get("volumeHandle")),
            "snapshot_handle_present": bool(source.get("snapshotHandle")),
        })
    optional_names = {
        "volumesnapshots.snapshot.storage.k8s.io",
        "volumesnapshotcontents.snapshot.storage.k8s.io",
        "backups.velero.io",
        "restores.velero.io",
    }
    optional_sources = [source for source in sources if source["resource"] in optional_names]
    status_by_resource = {source["resource"]: source["status"] for source in sources}
    return {
        "schema_version": 1,
        "namespace": namespace,
        "collected_at": utc_now(),
        "sources": sources,
        "claims": {"status": "collected", "items": claims},
        "persistent_volumes": {"status": "collected", "items": pv_items},
        "storage_classes": {"status": "collected", "items": storage_classes},
        "csi_drivers": {
            "status": "collected",
            "items": [
                {
                    "name": item["metadata"]["name"],
                    "attach_required": item.get("spec", {}).get("attachRequired"),
                    "pod_info_on_mount": item.get("spec", {}).get("podInfoOnMount"),
                    "fs_group_policy": item.get("spec", {}).get("fsGroupPolicy"),
                    "volume_lifecycle_modes": item.get("spec", {}).get("volumeLifecycleModes"),
                }
                for item in resources["csidrivers.storage.k8s.io"]
                if item["metadata"]["name"] in driver_names
            ],
        },
        "snapshot_metadata": {
            "status": status_by_resource["volumesnapshots.snapshot.storage.k8s.io"],
            "items": [safe_snapshot(item) for item in snapshots or []],
            "contents": snapshot_contents,
        },
        "backup_metadata": {
            "status": status_by_resource["backups.velero.io"],
            "items": [safe_velero(item) for item in resources["backups.velero.io"] or []],
        },
        "recovery_metadata": {
            "status": status_by_resource["restores.velero.io"],
            "items": [safe_velero(item) for item in resources["restores.velero.io"] or []],
        },
        "optional_collection_incomplete": any(
            source["status"] in {"not_authorized", "error"} for source in optional_sources
        ),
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
            args.output_dir / args.namespace / "resources" / "storage"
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
    print(f"[INFO] Storage inventory collected in: {report_path}")
    return 2 if report["optional_collection_incomplete"] else 0


if __name__ == "__main__":
    if __package__:
        from .collection_metadata import standalone
    else:
        from collection_metadata import standalone
    status = standalone()
    raise SystemExit(main() if status is None else status)
