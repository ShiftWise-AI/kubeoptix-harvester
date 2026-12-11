#!/usr/bin/env python3
"""Project cluster resources onto the fields used for assessment."""

import json
import re
import sys


SCALAR = object()
LABELS = object()
QUANTITIES = object()
SCALAR_LIST = object()
LABEL_KEYS = {
    "app", "name", "app.kubernetes.io/name", "app.kubernetes.io/instance",
    "type", "datacenter", "env", "kubernetes.io/arch",
    "node-role.kubernetes.io/worker", "node-role.kubernetes.io/infra",
    "node-role.kubernetes.io/router", "node-role.kubernetes.io/app",
    "node-role.kubernetes.io/storage", "node-role.kubernetes.io/3scale",
}
LABEL_VALUE = re.compile(r"^[A-Za-z0-9_.-]{0,63}$")
QUANTITY = re.compile(r"^[0-9.]+(?:m|n|u|Ki|Mi|Gi|Ti|Pi|Ei|k|K|M|G|T|P|E)?$")
REFERENCE = {"name": SCALAR}
KEY_REFERENCE = {"name": SCALAR, "key": SCALAR, "optional": SCALAR}
ENV = {
    "name": SCALAR,
    "valueFrom": {"secretKeyRef": KEY_REFERENCE, "configMapKeyRef": KEY_REFERENCE},
}
ENV_FROM = {"secretRef": REFERENCE, "configMapRef": REFERENCE}
PROBE = {
    "httpGet": {"path": SCALAR, "port": SCALAR},
    "tcpSocket": {"port": SCALAR},
    "exec": {},
}
CONTAINER = {
    "name": SCALAR, "image": SCALAR,
    "resources": {"requests": QUANTITIES, "limits": QUANTITIES},
    "env": [ENV], "envFrom": [ENV_FROM],
    "volumeMounts": [{"name": SCALAR, "mountPath": SCALAR, "readOnly": SCALAR}],
    "readinessProbe": PROBE, "livenessProbe": PROBE, "startupProbe": PROBE,
}
POD_SPEC = {
    "containers": [CONTAINER], "initContainers": [CONTAINER],
    "nodeName": SCALAR, "nodeSelector": LABELS,
    "imagePullSecrets": [REFERENCE],
    "volumes": [{
        "name": SCALAR, "persistentVolumeClaim": {"claimName": SCALAR},
        "emptyDir": {}, "configMap": REFERENCE, "secret": {"secretName": SCALAR},
        "projected": {},
    }],
}
METADATA = {
    "name": SCALAR, "namespace": SCALAR, "labels": LABELS,
    "ownerReferences": [{"name": SCALAR, "kind": SCALAR, "controller": SCALAR}],
}
POD_TEMPLATE = {"metadata": METADATA, "spec": POD_SPEC}
WORKLOAD_SPEC = {
    "replicas": SCALAR, "completions": SCALAR, "parallelism": SCALAR,
    "selector": {"matchLabels": LABELS}, "template": POD_TEMPLATE,
    "strategy": {"type": SCALAR}, "updateStrategy": {"type": SCALAR},
}
WORKLOAD_STATUS = {
    "readyReplicas": SCALAR, "availableReplicas": SCALAR,
    "desiredNumberScheduled": SCALAR, "numberReady": SCALAR,
    "numberAvailable": SCALAR, "succeeded": SCALAR,
}
WORKLOAD_KINDS = {
    "Deployment", "DeploymentConfig", "StatefulSet", "DaemonSet",
    "Job", "ReplicaSet", "ReplicationController",
}
SCHEMAS = {
    "Pod": {"spec": POD_SPEC, "status": {"qosClass": SCALAR}},
    "CronJob": {"spec": {"schedule": SCALAR, "jobTemplate": {"spec": WORKLOAD_SPEC}}},
    "Service": {"spec": {
        "type": SCALAR, "clusterIP": SCALAR, "externalName": SCALAR,
        "sessionAffinity": SCALAR, "selector": LABELS,
        "ports": [{"name": SCALAR, "port": SCALAR, "targetPort": SCALAR, "protocol": SCALAR}],
    }},
    "Route": {"spec": {
        "host": SCALAR, "wildcardPolicy": SCALAR, "to": REFERENCE,
        "port": {"targetPort": SCALAR},
        "tls": {"termination": SCALAR, "insecureEdgeTerminationPolicy": SCALAR},
    }, "status": {"ingress": [{"routerName": SCALAR, "routerCanonicalHostname": SCALAR}]}},
    "Node": {
        "status": {
            "capacity": QUANTITIES, "allocatable": QUANTITIES,
            "conditions": [{"type": SCALAR, "status": SCALAR}],
            "nodeInfo": {"kubeletVersion": SCALAR, "osImage": SCALAR, "containerRuntimeVersion": SCALAR},
        },
    },
    "HorizontalPodAutoscaler": {"spec": {
        "minReplicas": SCALAR, "maxReplicas": SCALAR,
        "scaleTargetRef": {"kind": SCALAR, "name": SCALAR},
        "metrics": [{"type": SCALAR, "resource": {
            "name": SCALAR, "target": {"averageUtilization": SCALAR},
        }}],
    }},
    "PersistentVolumeClaim": {"spec": {
        "accessModes": SCALAR_LIST, "storageClassName": SCALAR,
        "resources": {"requests": QUANTITIES},
    }},
    "PodDisruptionBudget": {"spec": {
        "minAvailable": SCALAR, "maxUnavailable": SCALAR,
        "selector": {"matchLabels": LABELS},
    }},
    "PodMetrics": {
        "timestamp": SCALAR, "window": SCALAR,
        "containers": [{"name": SCALAR, "usage": QUANTITIES}],
    },
    "ClusterServiceVersion": {
        "spec": {"displayName": SCALAR, "version": SCALAR, "provider": REFERENCE},
        "status": {"phase": SCALAR},
    },
    "PackageManifest": {"status": {
        "defaultChannel": SCALAR, "channels": [{"name": SCALAR, "currentCSV": SCALAR}],
    }},
}
for workload_kind in WORKLOAD_KINDS:
    SCHEMAS[workload_kind] = {"spec": WORKLOAD_SPEC, "status": WORKLOAD_STATUS}


def project(value, schema):
    if schema is SCALAR:
        return value if isinstance(value, (str, int, float, bool)) else None
    if schema is LABELS:
        if not isinstance(value, dict):
            return {}
        return {
            key: item for key, item in value.items()
            if key in LABEL_KEYS and isinstance(item, str) and LABEL_VALUE.fullmatch(item)
        }
    if schema is QUANTITIES:
        if not isinstance(value, dict):
            return {}
        return {
            key: item for key, item in value.items()
            if key in {"cpu", "memory", "pods", "storage"}
            and isinstance(item, (str, int, float)) and QUANTITY.fullmatch(str(item))
        }
    if schema is SCALAR_LIST:
        return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []
    if isinstance(schema, list):
        return [project(item, schema[0]) for item in value if isinstance(item, dict)] if isinstance(value, list) else []
    if not isinstance(value, dict):
        return {}
    return {key: project(value[key], child) for key, child in schema.items() if key in value}


def sanitize(document):
    if not isinstance(document, dict) or not isinstance(document.get("kind"), str):
        raise ValueError("Invalid resource manifest")
    if document["kind"] == "Secret":
        raise ValueError("Secret manifests must not be persisted")
    schema = {"apiVersion": SCALAR, "kind": SCALAR, "metadata": METADATA}
    schema.update(SCHEMAS.get(document["kind"], {}))
    result = project(document, schema)
    if document["kind"] == "ConfigMap":
        for field in ("data", "binaryData"):
            if isinstance(document.get(field), dict):
                result[field] = {key: None for key in document[field] if isinstance(key, str)}
    return result


def main():
    document = json.load(sys.stdin)
    json.dump(sanitize(document), sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
