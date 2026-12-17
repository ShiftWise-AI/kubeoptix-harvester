#!/usr/bin/env python3
"""Collect cluster-wide RBAC evidence without Secret or token contents."""

import argparse
import json
from pathlib import Path
import sys
import uuid

from network_isolation import metadata_only, now, read_list


RBAC_GROUP = "rbac.authorization.k8s.io"


def identity(item, namespaced=False):
    metadata = metadata_only(item)
    if namespaced and not metadata.get("namespace"):
        raise ValueError("namespaced object has no metadata.namespace")
    return {key: value for key, value in metadata.items() if key != "labels"}


def role_evidence(item, namespaced=False):
    rules = item.get("rules") or []
    if not isinstance(rules, list) or any(not isinstance(rule, dict) for rule in rules):
        raise ValueError("role rules must be an array of objects")
    return {
        "metadata": identity(item, namespaced),
        "rules": [
            {key: rule[key] for key in
             ("apiGroups", "resources", "resourceNames", "verbs", "nonResourceURLs")
             if key in rule}
            for rule in rules
        ],
    }


def binding_evidence(item, namespaced=False):
    ref = item.get("roleRef")
    subjects = item.get("subjects") or []
    if not isinstance(ref, dict) or not isinstance(subjects, list) or any(
        not isinstance(subject, dict) for subject in subjects
    ):
        raise ValueError("invalid binding roleRef or subjects")
    return {
        "metadata": identity(item, namespaced),
        "roleRef": {key: ref[key] for key in ("apiGroup", "kind", "name") if key in ref},
        "subjects": [
            {key: subject[key] for key in ("kind", "name", "namespace", "apiGroup")
             if key in subject}
            for subject in subjects
        ],
    }


def account_evidence(item):
    return {
        "metadata": identity(item, True),
        "automountServiceAccountToken": item.get("automountServiceAccountToken"),
    }


def resolve_bindings(bindings, roles, cluster_roles, accounts, namespaced):
    role_index = {
        (role["metadata"].get("namespace"), role["metadata"]["name"]): role
        for role in roles.get("items") or []
    }
    cluster_index = {
        role["metadata"]["name"]: role for role in cluster_roles.get("items") or []
    }
    account_index = {
        (account["metadata"]["namespace"], account["metadata"]["name"])
        for account in accounts.get("items") or []
    }
    incomplete = False
    for binding in bindings.get("items") or []:
        namespace = binding["metadata"].get("namespace") if namespaced else None
        ref = binding["roleRef"]
        kind, name = ref.get("kind"), ref.get("name")
        role = None
        source = None
        if (ref.get("apiGroup") == RBAC_GROUP and isinstance(name, str) and name
                and kind == "ClusterRole"):
            source = cluster_roles
            role = cluster_index.get(name)
        elif (ref.get("apiGroup") == RBAC_GROUP and isinstance(name, str) and name
              and kind == "Role" and namespaced):
            source = roles
            role = role_index.get((namespace, name))
        if role is not None:
            binding["resolution"] = {"status": "resolved", "role": role}
        else:
            status = (
                "invalid_reference" if source is None
                else "source_error" if source["status"] == "error"
                else "not_found"
            )
            binding["resolution"] = {"status": status, "role": None}
            incomplete |= status != "not_found"
        binding["scope"] = {"kind": "namespace", "namespace": namespace} if namespaced else {
            "kind": "cluster", "namespace": None,
        }
        for subject in binding["subjects"]:
            if subject.get("kind") != "ServiceAccount":
                continue
            subject_namespace = subject.get("namespace") or namespace
            subject["resolved_namespace"] = subject_namespace
            if not subject_namespace or not subject.get("name"):
                subject["account_status"] = "invalid_reference"
            elif accounts["status"] == "error":
                subject["account_status"] = "source_error"
            else:
                subject["account_status"] = (
                    "observed" if (subject_namespace, subject["name"]) in account_index
                    else "not_found"
                )
    return incomplete


def collect_inventory(run_id):
    roles = read_list(f"roles.{RBAC_GROUP}", transform=lambda item: role_evidence(item, True),
                      all_namespaces=True)
    cluster_roles = read_list(f"clusterroles.{RBAC_GROUP}", transform=role_evidence)
    bindings = read_list(f"rolebindings.{RBAC_GROUP}",
                         transform=lambda item: binding_evidence(item, True), all_namespaces=True)
    cluster_bindings = read_list(f"clusterrolebindings.{RBAC_GROUP}", transform=binding_evidence)
    accounts = read_list("serviceaccounts", transform=account_evidence, all_namespaces=True)
    namespaces = read_list("namespaces", transform=lambda item: {"metadata": identity(item)})
    incomplete_namespaced = resolve_bindings(bindings, roles, cluster_roles, accounts, True)
    incomplete_cluster = resolve_bindings(cluster_bindings, roles, cluster_roles, accounts, False)
    sources = (roles, cluster_roles, bindings, cluster_bindings, accounts, namespaces)
    incomplete = incomplete_namespaced or incomplete_cluster or any(
        source["status"] == "error" for source in sources
    )
    return {
        "schema_version": 1, "run_id": run_id, "collected_at": now(),
        "status": "incomplete" if incomplete else "collected",
        "namespaces": namespaces, "service_accounts": accounts,
        "roles": roles, "cluster_roles": cluster_roles,
        "role_bindings": bindings, "cluster_role_bindings": cluster_bindings,
    }, incomplete


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-o", "--output-dir", type=Path, default=Path("/app/data/assessment"))
    args = parser.parse_args()
    run_id = uuid.uuid4().hex
    inventory, incomplete = collect_inventory(run_id)
    path = args.output_dir / "_cluster" / "rbac" / f"run-{run_id}" / "inventory.json"
    try:
        path.parent.mkdir(parents=True, exist_ok=False)
        path.write_text(json.dumps(inventory, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"ERROR: RBAC collection failed: {exc}", file=sys.stderr)
        return 1
    missing_roles = sum(
        binding["resolution"]["status"] == "not_found"
        for source in (inventory["role_bindings"], inventory["cluster_role_bindings"])
        for binding in source.get("items") or []
    )
    if missing_roles:
        print(f"WARNING: {missing_roles} RBAC binding(s) reference roles not found; "
              f"see {path}", file=sys.stderr)
    if incomplete:
        print("ERROR: RBAC collection incomplete; see inventory statuses", file=sys.stderr)
        return 2
    print(f"[INFO] RBAC inventory collected in: {path}")
    return 0


if __name__ == "__main__":
    if __package__:
        from .collection_metadata import standalone
    else:
        from collection_metadata import standalone
    status = standalone()
    raise SystemExit(main() if status is None else status)
