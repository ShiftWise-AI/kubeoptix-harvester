#!/usr/bin/env python3
"""Collect SCC grants, workload templates and admitted Pod security evidence."""

import argparse
import json
from pathlib import Path
import re
import sys
import uuid

from network_isolation import metadata_only, now, optional_resource, read_list, run_oc


SCC_RESOURCE = "securitycontextconstraints.security.openshift.io"
WORKLOAD_RESOURCES = (
    "deployments.apps", "statefulsets.apps", "daemonsets.apps",
    "replicasets.apps", "replicationcontrollers", "jobs.batch", "cronjobs.batch",
    "deploymentconfigs.apps.openshift.io",
)
SCC_FIELDS = (
    "priority", "allowPrivilegedContainer", "allowPrivilegeEscalation",
    "defaultAllowPrivilegeEscalation", "allowedCapabilities", "defaultAddCapabilities",
    "requiredDropCapabilities", "allowHostDirVolumePlugin", "allowHostIPC",
    "allowHostNetwork", "allowHostPID", "allowHostPorts", "allowedFlexVolumes",
    "allowedUnsafeSysctls", "forbiddenSysctls", "fsGroup", "readOnlyRootFilesystem",
    "runAsUser", "seLinuxContext", "seccompProfiles",
    "supplementalGroups", "users", "groups", "volumes", "allowedCSIDrivers",
    "userNamespaceLevel", "allowHostUsers",
)


def identity(item):
    metadata = metadata_only(item)
    metadata["ownerReferences"] = [
        {key: owner[key] for key in ("apiVersion", "kind", "name", "uid", "controller")
         if key in owner}
        for owner in item.get("metadata", {}).get("ownerReferences", [])
    ]
    return metadata


def scc_evidence(item):
    return {
        "apiVersion": item.get("apiVersion"), "kind": item.get("kind"),
        "metadata": metadata_only(item),
        **{key: item[key] for key in SCC_FIELDS if key in item},
    }


def role_evidence(item):
    rules = [
        rule for rule in (item.get("rules") or [])
        if any(group in ("*", "security.openshift.io") for group in rule.get("apiGroups", []))
        and any(resource in ("*", "securitycontextconstraints")
                for resource in rule.get("resources", []))
        and any(verb in ("*", "use") for verb in rule.get("verbs", []))
    ]
    return {
        "metadata": metadata_only(item),
        "rules": [
            {key: rule[key] for key in ("apiGroups", "resources", "verbs", "resourceNames")
             if key in rule}
            for rule in rules
        ],
    }


def binding_evidence(item):
    return {
        "metadata": metadata_only(item),
        "roleRef": {key: item["roleRef"][key] for key in ("apiGroup", "kind", "name")
                    if key in item["roleRef"]},
        "subjects": [
            {key: subject[key] for key in ("kind", "name", "namespace", "apiGroup")
             if key in subject}
            for subject in item.get("subjects", [])
        ],
    }


def security_spec(spec):
    return {
        "serviceAccountName": spec.get("serviceAccountName") or "default",
        "securityContext": spec.get("securityContext", {}),
        **{key: spec.get(key, False) for key in ("hostNetwork", "hostPID", "hostIPC")},
        "hostUsers": spec.get("hostUsers"),
        "containers": [
            {
                "name": container["name"], "container_type": field,
                "securityContext": container.get("securityContext", {}),
                "volumeMounts": [
                    {key: mount[key] for key in (
                        "name", "mountPath", "readOnly", "recursiveReadOnly",
                        "mountPropagation", "subPath", "subPathExpr",
                    ) if key in mount}
                    | {"readOnly": mount.get("readOnly", False)}
                    for mount in container.get("volumeMounts", [])
                ],
            }
            for field in ("containers", "initContainers", "ephemeralContainers")
            for container in spec.get(field, [])
        ],
        # Keep volume types, not Secret projections, CSI credentials or inline data.
        "volumes": [
            {"name": volume["name"], "types": sorted(key for key in volume if key != "name")}
            for volume in spec.get("volumes", [])
        ],
    }


def pod_evidence(item):
    annotations = item.get("metadata", {}).get("annotations", {})
    scc = annotations.get("openshift.io/scc")
    runtime = [
        {
            "name": container["name"], "container_type": field,
            "identity": (
                {"status": "observed", "source": "pod.status", "linux": container["user"]["linux"]}
                if isinstance(container.get("user"), dict)
                and isinstance(container["user"].get("linux"), dict)
                else {"status": "not_available"}
            ),
            "capabilities": {"status": "not_available"},
        }
        for field in ("containerStatuses", "initContainerStatuses", "ephemeralContainerStatuses")
        for container in item.get("status", {}).get(field, [])
    ]
    return {
        "metadata": identity(item),
        "admitted_spec": security_spec(item.get("spec", {})),
        "admission": {
            "status": "observed", "source": "persisted_pod",
            "effective_scc": scc,
            "scc_status": "observed" if scc else "not_available",
            "scc_source": "metadata.annotations.openshift.io/scc" if scc else None,
        },
        "runtime": {"containers": runtime, "filesystem_writability": {"status": "not_collected"}},
    }


def workload_evidence(item):
    spec = item.get("spec", {})
    if item.get("kind") == "CronJob":
        spec = spec.get("jobTemplate", {}).get("spec", {})
    return {
        "apiVersion": item.get("apiVersion"), "kind": item.get("kind"),
        "metadata": identity(item),
        "declared_template": security_spec(spec.get("template", {}).get("spec", {})),
        "template_source": "persisted_controller_not_original_manifest",
    }


def associate_pods(workloads, pods):
    by_uid = {item["metadata"].get("uid"): item for item in workloads
              if item["metadata"].get("uid")}
    for workload in workloads:
        workload["admitted_pods"] = []
    for pod in pods:
        owners = pod["metadata"]["ownerReferences"]
        seen = set()
        while owners:
            owner = next((ref for ref in owners if ref.get("controller")), None)
            if not owner or owner.get("uid") in seen:
                break
            seen.add(owner.get("uid"))
            workload = by_uid.get(owner.get("uid"))
            if workload is None:
                break
            workload["admitted_pods"].append({
                "name": pod["metadata"]["name"], "uid": pod["metadata"].get("uid"),
                "effective_scc": pod["admission"]["effective_scc"],
                "scc_status": pod["admission"]["scc_status"],
            })
            owners = workload["metadata"]["ownerReferences"]
    for workload in workloads:
        workload["effective_sccs"] = sorted({
            pod["effective_scc"] for pod in workload["admitted_pods"] if pod["effective_scc"]
        })
        workload["effective_scc_status"] = (
            "observed" if workload["admitted_pods"]
            and all(pod["effective_scc"] for pod in workload["admitted_pods"])
            else "not_available"
        )


def service_account_grants(namespace, accounts, sccs, roles, cluster_roles, bindings):
    result = []
    for account in accounts:
        name = account["metadata"]["name"]
        username = f"system:serviceaccount:{namespace}:{name}"
        groups = {"system:serviceaccounts", f"system:serviceaccounts:{namespace}",
                  "system:authenticated"}
        grants = []
        for scc in sccs:
            scc_name = scc["metadata"]["name"]
            sources = []
            if username in scc.get("users", []) or groups.intersection(scc.get("groups", [])):
                sources.append({"source": "scc.users_or_groups", "name": scc_name})
            for binding in bindings:
                if not any(
                    (subject.get("kind") == "ServiceAccount" and subject.get("name") == name
                     and subject.get("namespace", binding["metadata"].get("namespace")) == namespace)
                    or (subject.get("kind") == "User" and subject.get("name") == username)
                    or (subject.get("kind") == "Group" and subject.get("name") in groups)
                    for subject in binding["subjects"]
                ):
                    continue
                ref = binding["roleRef"]
                candidates = (
                    cluster_roles if ref.get("kind") == "ClusterRole"
                    else roles if ref.get("kind") == "Role" else []
                )
                if any(
                    role["metadata"]["name"] == ref.get("name")
                    and any(not rule.get("resourceNames") or scc_name in rule["resourceNames"]
                            for rule in role["rules"])
                    for role in candidates
                ):
                    sources.append({"source": "rbac", "binding": binding["metadata"],
                                    "roleRef": ref})
            if sources:
                grants.append({"scc": scc_name, "sources": sources})
        result.append({"metadata": account["metadata"], "username": username, "grants": grants,
                       "authorization_scope": "observed_scc_and_rbac_grants_not_access_review"})
    return result


def collect_inventory(namespace, run_id):
    try:
        discovered = set(run_oc(["api-resources", "-o", "name"]).splitlines())
        discovery_error = None
    except RuntimeError as exc:
        discovered, discovery_error = set(), str(exc)
    sccs = optional_resource(SCC_RESOURCE, discovered, discovery_error, transform=scc_evidence)
    cluster_roles = read_list("clusterroles.rbac.authorization.k8s.io", transform=role_evidence)
    cluster_bindings = read_list("clusterrolebindings.rbac.authorization.k8s.io",
                                 transform=binding_evidence)
    roles = read_list("roles.rbac.authorization.k8s.io", namespace, role_evidence)
    bindings = read_list("rolebindings.rbac.authorization.k8s.io", namespace, binding_evidence)
    accounts = read_list("serviceaccounts", namespace, lambda item: {"metadata": metadata_only(item)})
    pods = read_list("pods", namespace, pod_evidence)
    workloads = {
        resource: (
            optional_resource(resource, discovered, discovery_error, namespace, workload_evidence)
            if resource == "deploymentconfigs.apps.openshift.io"
            else read_list(resource, namespace, workload_evidence)
        )
        for resource in WORKLOAD_RESOURCES
    }
    associate_pods(
        [item for source in workloads.values() for item in source.get("items") or []],
        pods.get("items") or [],
    )
    sources = [sccs, cluster_roles, cluster_bindings, roles, bindings, accounts, pods,
               *workloads.values()]
    incomplete = discovery_error is not None or any(
        source["status"] in ("error", "not_collected") for source in sources
    )
    authorization_sources = [sccs, cluster_roles, cluster_bindings, roles, bindings, accounts]
    authorization_complete = all(
        source["status"] in ("collected", "not_configured") for source in authorization_sources
    )
    report = {
        "schema_version": 1, "run_id": run_id, "namespace": namespace, "collected_at": now(),
        "cluster_inventory": f"_cluster/security-context/run-{run_id}/inventory.json",
        "roles": roles, "bindings": bindings, "service_accounts": accounts,
        "pods": pods, "workloads": workloads,
        "service_account_authorization": {
            "status": (
                "not_available" if sccs["status"] == "not_available"
                else "collected" if authorization_complete else "incomplete"
            ),
            "absence_means_denied": False,
            "items": service_account_grants(
                namespace, accounts.get("items") or [], sccs.get("items") or [],
                roles.get("items") or [], cluster_roles.get("items") or [],
                [*(bindings.get("items") or []), *(cluster_bindings.get("items") or [])],
            ),
        },
    }
    cluster = {
        "schema_version": 1, "run_id": run_id, "collected_for_namespace": namespace,
        "collected_at": now(), "sccs": sccs, "roles": cluster_roles, "bindings": cluster_bindings,
        "api_discovery": {"status": "error" if discovery_error else "collected",
                          "error": discovery_error},
    }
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
            (args.output_dir / args.namespace / "resources" / "security-context"
             / f"run-{run_id}" / "inventory.json", report),
            (args.output_dir / report["cluster_inventory"], cluster),
        ):
            path.parent.mkdir(parents=True, exist_ok=False)
            path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"ERROR: Security context collection failed: {exc}", file=sys.stderr)
        return 1
    if incomplete:
        print("ERROR: Security context collection incomplete; see inventory statuses", file=sys.stderr)
        return 2
    print(f"[INFO] Security context inventory collected for namespace: {args.namespace}")
    return 0


if __name__ == "__main__":
    if __package__:
        from .collection_metadata import standalone
    else:
        from collection_metadata import standalone
    status = standalone()
    raise SystemExit(main() if status is None else status)
