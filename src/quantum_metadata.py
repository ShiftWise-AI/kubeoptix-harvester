#!/usr/bin/env python3
"""Collect evidence for cryptographic migration without inferring readiness."""

import argparse
import datetime
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


ANNOTATION_PREFIX = "harvester.kubeoptix.io/"
FIELDS = ("data_classification", "confidentiality_years")
HOSTNAME = re.compile(r"(?=.{1,253}\Z)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\Z")


def oc_items(kind, namespace):
    try:
        result = subprocess.run(
            ["oc", "get", kind, "-n", namespace, "-o", "json"],
            check=True, capture_output=True, text=True,
        )
    except subprocess.CalledProcessError as exc:
        raise ValueError(f"could not read {kind}: {exc.stderr.strip()}") from exc
    data = json.loads(result.stdout)
    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        raise ValueError(f"invalid {kind} response: items must be a list")
    return data["items"]


def validate_values(values):
    classification = values.get("data_classification")
    years = values.get("confidentiality_years")
    if classification is not None and (
        not isinstance(classification, str) or not classification.strip()
        or len(classification) > 256 or any(ord(char) < 32 for char in classification)
    ):
        raise ValueError("data_classification must be a nonempty string of at most 256 characters")
    if years is not None and (isinstance(years, bool) or not isinstance(years, int) or years < 0):
        raise ValueError("confidentiality_years must be a nonnegative integer")
    return {field: values.get(field) for field in FIELDS}


def load_declarations(path):
    if path is None:
        return {}
    with open(path, encoding="utf-8") as source:
        data = json.load(source)
    if not isinstance(data, dict) or set(data) != {"resources"} or not isinstance(data["resources"], list):
        raise ValueError("declarations must contain only a resources array")
    declarations = {}
    for item in data["resources"]:
        if not isinstance(item, dict) or set(item) - {"kind", "name", *FIELDS}:
            raise ValueError("invalid declaration fields")
        kind, name = item.get("kind"), item.get("name")
        if kind not in ("route", "pod") or not isinstance(name, str) or not name:
            raise ValueError("each declaration needs kind route or pod and a resource name")
        key = (kind, name)
        if key in declarations:
            raise ValueError(f"duplicate declaration for {kind}/{name}")
        declarations[key] = validate_values(item)
    return declarations


def declared_evidence(kind, obj, declarations):
    metadata = obj["metadata"]
    annotations = metadata.get("annotations") or {}
    classification = annotations.get(ANNOTATION_PREFIX + "data-classification")
    raw_years = annotations.get(ANNOTATION_PREFIX + "confidentiality-years")
    if raw_years is not None and (not isinstance(raw_years, str) or not raw_years.isascii() or not raw_years.isdecimal()):
        raise ValueError(f"invalid confidentiality-years annotation on {kind}/{metadata['name']}")
    values = validate_values({
        "data_classification": classification,
        "confidentiality_years": int(raw_years) if raw_years is not None else None,
    })
    return {
        "annotations": values,
        "operator_file": declarations.get((kind, metadata["name"])),
    }


def probe_tls(host, port=443):
    if not isinstance(host, str) or not HOSTNAME.fullmatch(host):
        return {"status": "invalid_host", "protocol": None, "cipher": None, "key_exchange": None,
                "verification_error": None}
    try:
        result = subprocess.run(
            ["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host,
             "-verify_hostname", host, "-verify_return_error", "-brief"],
            input="", capture_output=True, text=True, timeout=10,
        )
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "protocol": None, "cipher": None, "key_exchange": None,
                "verification_error": None}
    output = result.stdout + "\n" + result.stderr
    fields = {}
    for line in output.splitlines():
        name, separator, value = line.partition(":")
        if separator and (name in ("Protocol version", "Ciphersuite", "Server Temp Key",
                                   "Peer Temp Key", "Verification error")
                          or re.fullmatch(r"Negotiated TLS\S+ group", name)):
            fields[name] = value.strip()
    negotiated_group = next(
        (value for name, value in fields.items() if name.startswith("Negotiated TLS")), None,
    )
    return {
        "status": "verified" if result.returncode == 0 else "handshake_or_verification_failed",
        "protocol": fields.get("Protocol version"),
        "cipher": fields.get("Ciphersuite"),
        "key_exchange": negotiated_group or fields.get("Server Temp Key") or fields.get("Peer Temp Key"),
        "verification_error": fields.get("Verification error"),
    }


def collect(namespace, declarations, active):
    routes = oc_items("routes.route.openshift.io", namespace)
    pods = oc_items("pods", namespace)
    used = set()
    route_evidence = []
    probe_failed = False
    for route in routes:
        name = route["metadata"]["name"]
        used.add(("route", name))
        spec = route.get("spec") or {}
        tls = spec.get("tls")
        host = spec.get("host")
        evidence = {
            "name": name, "host": host,
            "tls_termination": (tls or {}).get("termination"),
            "hndl_declarations": declared_evidence("route", route, declarations),
            "tls_observation": None,
        }
        route_evidence.append(evidence)
    pod_evidence = []
    for pod in pods:
        name = pod["metadata"]["name"]
        used.add(("pod", name))
        containers = []
        for spec_key, status_key in (
            ("containers", "containerStatuses"),
            ("initContainers", "initContainerStatuses"),
            ("ephemeralContainers", "ephemeralContainerStatuses"),
        ):
            statuses = {
                status["name"]: status.get("imageID")
                for status in (pod.get("status", {}).get(status_key) or [])
            }
            containers.extend(
                {"name": container["name"], "type": spec_key,
                 "image": container.get("image"), "image_id": statuses.get(container["name"])}
                for container in (pod.get("spec", {}).get(spec_key) or [])
            )
        pod_evidence.append({
            "name": name, "containers": containers,
            "hndl_declarations": declared_evidence("pod", pod, declarations),
        })
    unused = set(declarations) - used
    if unused:
        raise ValueError("declarations refer to resources not found: " +
                         ", ".join(f"{kind}/{name}" for kind, name in sorted(unused)))
    if active:
        for route, evidence in zip(routes, route_evidence):
            if (route.get("spec") or {}).get("tls"):
                evidence["tls_observation"] = probe_tls(evidence["host"])
                probe_failed |= evidence["tls_observation"]["status"] != "verified"
    openssl_version = None
    if active:
        openssl_version = subprocess.run(
            ["openssl", "version"], check=True, capture_output=True, text=True,
        ).stdout.strip()
    return {
        "schema_version": 1,
        "namespace": namespace,
        "collected_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "tls_probe_enabled": active,
        "tls_client": openssl_version,
        "limitations": [
            "One local TLS client and one handshake per TLS route; not a compatibility or PQC assessment.",
            "Image identifiers do not establish application or TLS library versions.",
            "HNDL declarations are operator-provided evidence, not inferred risk.",
        ],
        "routes": route_evidence,
        "pods": pod_evidence,
    }, probe_failed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-n", "--namespace", required=True)
    parser.add_argument("-o", "--output-dir", default="/app/data/assessment")
    parser.add_argument("--hndl-file", help="JSON file of operator declarations for this namespace")
    parser.add_argument("--probe-routes", action="store_true", help="actively test TLS routes on port 443")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", args.namespace):
        parser.error("invalid namespace")
    try:
        declarations = load_declarations(args.hndl_file)
        report, probe_failed = collect(args.namespace, declarations, args.probe_routes)
        os.umask(0o077)
        parent = Path(args.output_dir) / args.namespace / "resources" / "quantum-metadata"
        parent.mkdir(parents=True, exist_ok=True)
        run = Path(tempfile.mkdtemp(prefix="run-", dir=parent))
        output = run / "evidence.json"
        with output.open("x", encoding="utf-8") as destination:
            json.dump(report, destination, indent=2)
            destination.write("\n")
        print(f"Evidence written to {output}")
        if probe_failed:
            print("ERROR: one or more TLS probes failed; see evidence for status", file=sys.stderr)
            return 1
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: quantum metadata collection failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
