#!/usr/bin/env python3
"""Collect network isolation policy and selector evidence."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
import sys
import uuid


NAMESPACED_POLICIES = (
    "networkpolicies.networking.k8s.io",
    "egressfirewalls.k8s.ovn.org",
    "egressnetworkpolicies.network.openshift.io",
    "networkpolicies.crd.projectcalico.org",
    "networkpolicies.projectcalico.org",
    "ciliumnetworkpolicies.cilium.io",
)
CLUSTER_POLICIES = (
    "adminnetworkpolicies.policy.networking.k8s.io",
    "baselineadminnetworkpolicies.policy.networking.k8s.io",
    "globalnetworkpolicies.crd.projectcalico.org",
    "globalnetworkpolicies.projectcalico.org",
    "ciliumclusterwidenetworkpolicies.cilium.io",
)
CNI_RESOURCE = "networks.config.openshift.io"


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def run_oc(arguments):
    result = subprocess.run(["oc", *arguments], capture_output=True, text=True, check=False)
    if result.returncode:
        if re.search(r"\b(forbidden|unauthorized)\b", result.stderr, re.IGNORECASE):
            raise RuntimeError("Forbidden or Unauthorized")
        raise RuntimeError(f"oc exited with status {result.returncode}")
    return result.stdout


def metadata_only(item):
    metadata = item.get("metadata")
    if not isinstance(metadata, dict) or not isinstance(metadata.get("name"), str):
        raise ValueError("object has no metadata.name")
    return {
        key: metadata[key]
        for key in ("name", "namespace", "uid", "resourceVersion", "creationTimestamp", "labels")
        if key in metadata
    }


def read_list(resource, namespace=None, transform=None, all_namespaces=False):
    arguments = ["get", resource]
    if namespace is not None:
        arguments.extend(["-n", namespace])
    if all_namespaces:
        arguments.append("--all-namespaces")
    arguments.extend(["-o", "json"])
    try:
        payload = json.loads(run_oc(arguments))
        if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
            raise ValueError("expected an items array")
        items = payload["items"]
        if any(not isinstance(item, dict) for item in items):
            raise ValueError("expected objects in items array")
        for item in items:
            metadata_only(item)
        if transform is not None:
            items = [transform(item) for item in items]
    except (RuntimeError, ValueError) as exc:
        return {
            "status": "error",
            "collection_status": (
                "not_authorized" if str(exc) == "Forbidden or Unauthorized" else "failed"
            ),
            "items": None,
            "error": str(exc),
            "observed_at": now(),
        }
    return {
        "status": "collected" if items else "not_configured",
        "collection_status": "collected" if items else "empty",
        "items": items,
        "observed_at": now(),
    }


def pod_evidence(item):
    spec = item.get("spec", {})
    status = item.get("status", {})
    if not isinstance(spec, dict) or not isinstance(status, dict):
        raise ValueError("invalid pod spec or status")
    return {
        "metadata": metadata_only(item),
        "hostNetwork": spec.get("hostNetwork", False),
        "podIP": status.get("podIP"),
        "podIPs": status.get("podIPs", []),
    }


def namespace_evidence(item):
    return {"metadata": metadata_only(item)}


def network_evidence(item):
    return {
        "apiVersion": item.get("apiVersion"),
        "kind": item.get("kind"),
        "metadata": metadata_only(item),
        "spec": item.get("spec"),
        "status": item.get("status"),
    }


def optional_resource(resource, discovered, discovery_error, namespace=None, transform=None):
    if discovery_error is not None:
        return {"status": "not_collected", "collection_status": "not_collected",
                "items": None, "error": discovery_error}
    if resource not in discovered:
        return {"status": "not_available", "collection_status": "not_available", "items": None}
    return read_list(resource, namespace, transform)


def collect_inventory(namespace, run_id):
    try:
        discovered = set(run_oc(["api-resources", "-o", "name"]).splitlines())
        discovery_error = None
    except RuntimeError as exc:
        discovered = set()
        discovery_error = str(exc)

    namespaced = {
        NAMESPACED_POLICIES[0]: read_list(NAMESPACED_POLICIES[0], namespace),
    }
    for resource in NAMESPACED_POLICIES[1:]:
        namespaced[resource] = optional_resource(resource, discovered, discovery_error, namespace)
    cluster_policies = {
        resource: optional_resource(resource, discovered, discovery_error)
        for resource in CLUSTER_POLICIES
    }
    cluster = {
        "schema_version": 1,
        "run_id": run_id,
        "collected_for_namespace": namespace,
        "collected_at": now(),
        "api_discovery": {
            "status": "error" if discovery_error else "collected",
            "error": discovery_error,
        },
        "namespaces": read_list("namespaces", transform=namespace_evidence),
        "policies": cluster_policies,
        "network_configuration": optional_resource(
            CNI_RESOURCE, discovered, discovery_error, transform=network_evidence
        ),
    }
    report = {
        "schema_version": 1,
        "run_id": run_id,
        "namespace": namespace,
        "collected_at": now(),
        "cluster_inventory": f"_cluster/network-isolation/run-{run_id}/inventory.json",
        "policies": namespaced,
        "pods": read_list("pods", namespace, pod_evidence),
        "effective_flow": {"status": "not_collected"},
    }
    sources = [
        *namespaced.values(), report["pods"], *cluster_policies.values(),
        cluster["namespaces"], cluster["network_configuration"], cluster["api_discovery"],
    ]
    incomplete = any(source["status"] in ("error", "not_collected") for source in sources)
    return report, cluster, incomplete


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-n", "--namespace", required=True)
    parser.add_argument("-o", "--output-dir", type=Path, default=Path("/app/data/assessment"))
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", args.namespace):
        parser.error("invalid namespace")
    try:
        run_id = uuid.uuid4().hex
        report, cluster, incomplete = collect_inventory(args.namespace, run_id)
        for path, data in (
            (args.output_dir / args.namespace / "resources" / "network-isolation"
             / f"run-{run_id}" / "inventory.json", report),
            (args.output_dir / report["cluster_inventory"], cluster),
        ):
            path.parent.mkdir(parents=True, exist_ok=False)
            path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"ERROR: Network isolation collection failed: {exc}", file=sys.stderr)
        return 1
    if incomplete:
        print("ERROR: Network isolation collection incomplete; see inventory statuses", file=sys.stderr)
        return 2
    print(f"[INFO] Network isolation inventory collected for namespace: {args.namespace}")
    return 0


if __name__ == "__main__":
    if __package__:
        from .collection_metadata import standalone
    else:
        from collection_metadata import standalone
    status = standalone()
    raise SystemExit(main() if status is None else status)
