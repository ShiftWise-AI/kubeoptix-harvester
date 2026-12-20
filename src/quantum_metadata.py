#!/usr/bin/env python3
"""Collect evidence for cryptographic migration without inferring readiness."""

import argparse
from contextlib import ExitStack
import datetime
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import sys
import tempfile

try:
    from certificate_assessment import (
        ASSESSMENT_ENGINE_VERSION,
        CRYPTOGRAPHIC_RULES_VERSION,
        deduplicate_certificates,
        enrich_certificate,
    )
except ModuleNotFoundError:
    from src.certificate_assessment import (
        ASSESSMENT_ENGINE_VERSION,
        CRYPTOGRAPHIC_RULES_VERSION,
        deduplicate_certificates,
        enrich_certificate,
    )


ANNOTATION_PREFIX = "harvester.kubeoptix.io/"
FIELDS = ("data_classification", "confidentiality_years")
EVIDENCE_CATEGORIES = (
    "clients", "servers", "tls_libraries", "integrations", "tls_interoperability",
    "pki", "cryptographic_policy", "key_protection", "performance",
    "monitoring", "recovery", "hndl",
)
REQUIRED_READINESS_VALIDATIONS = ("clients", "servers", "tls_libraries", "pki")
EVIDENCE_STATUSES = ("documented", "passed", "failed", "not_tested", "not_applicable", "unknown")
HOSTNAME = re.compile(r"(?=.{1,253}\Z)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\Z")


def oc_items(kind, namespace):
    try:
        result = subprocess.run(
            ["oc", "get", kind, "-n", namespace, "-o", "json"],
            check=True, capture_output=True, text=True,
        )
    except subprocess.CalledProcessError as exc:
        detail = (
            "Forbidden or Unauthorized"
            if re.search(r"\b(forbidden|unauthorized)\b", exc.stderr or "", re.IGNORECASE)
            else f"exit status {exc.returncode}"
        )
        raise ValueError(f"could not read {kind}: {detail}") from exc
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


def load_evidence(path, namespace):
    if path is None:
        return []
    with open(path, encoding="utf-8") as source:
        data = json.load(source)
    if not isinstance(data, dict) or set(data) != {"namespace", "evidence"}:
        raise ValueError("evidence file must contain namespace and evidence")
    if data["namespace"] != namespace or not isinstance(data["evidence"], list):
        raise ValueError("evidence namespace must match and evidence must be an array")
    required = {"category", "subject", "status", "source", "observed_at", "details", "references"}
    for record in data["evidence"]:
        if not isinstance(record, dict) or set(record) != required:
            raise ValueError("evidence records must contain exactly: " + ", ".join(sorted(required)))
        if record["category"] not in EVIDENCE_CATEGORIES or record["status"] not in EVIDENCE_STATUSES:
            raise ValueError("invalid evidence category or status")
        for field in ("subject", "source", "observed_at"):
            if not isinstance(record[field], str) or not record[field].strip():
                raise ValueError(f"evidence {field} must be a nonempty string")
        try:
            observed = datetime.datetime.fromisoformat(record["observed_at"].replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("evidence observed_at must be an ISO 8601 timestamp with timezone") from exc
        if observed.tzinfo is None or observed.utcoffset() is None:
            raise ValueError("evidence observed_at must include a timezone")
        if not isinstance(record["details"], dict) or not record["details"]:
            raise ValueError("evidence details must be a nonempty object")
        if not isinstance(record["references"], list) or not all(
            isinstance(reference, str) and reference.strip() for reference in record["references"]
        ):
            raise ValueError("evidence references must be an array of nonempty strings")
    return data["evidence"]


def certificate_evidence(path, namespace):
    if path is None:
        return {"status": "not_collected", "certificates": []}
    root = Path(path)
    if not root.is_dir():
        raise ValueError("certificate run directory not found")
    certificates = []
    field_names = {
        "namespace": "namespace", "resource": "resource", "key": "key",
        "certificate_index": "certificate_index", "subject": "subject", "issuer": "issuer",
        "serial": "serial", "notBefore": "not_before", "notAfter": "not_after",
        "signature_algorithm": "signature_algorithm", "public_key_algorithm": "public_key_algorithm",
        "public_key_details": "public_key_details", "public_key_curve": "public_key_curve",
        "certificate_version": "certificate_version", "public_key_oid": "public_key_oid",
        "signature_algorithm_oid": "signature_algorithm_oid",
    }
    extensions = {
        "X509v3 Subject Alternative Name": "subject_alternative_name",
        "X509v3 Basic Constraints": "basic_constraints",
        "X509v3 Key Usage": "key_usage",
        "X509v3 Extended Key Usage": "extended_key_usage",
        "X509v3 Subject Key Identifier": "subject_key_identifier",
        "X509v3 Authority Key Identifier": "authority_key_identifier",
    }
    for item in sorted(root.glob("*/*/*.txt")):
        if item.is_symlink() or not item.is_file():
            raise ValueError("invalid certificate metadata file")
        fields = {name: None for name in field_names.values()}
        fields["sha256_fingerprint"] = None
        fields["certificate_version"] = None
        fields["public_key_oid"] = None
        fields["signature_algorithm_oid"] = None
        fields["extensions"] = {}
        current_extension = None
        for line in item.read_text(encoding="utf-8").splitlines():
            if line[:1].isspace():
                if current_extension is None:
                    raise ValueError(f"unexpected certificate metadata in {item}")
                fields["extensions"][current_extension]["value"].append(line.strip())
                continue
            current_extension = None
            name, separator, value = line.partition("=")
            if separator:
                target = field_names.get(name)
                if name.lower() == "sha256 fingerprint":
                    target = "sha256_fingerprint"
                if target is None:
                    raise ValueError(f"unknown certificate metadata field in {item}: {name}")
                fields[target] = int(value) if target == "certificate_index" else value
                continue
            name, separator, value = line.partition(":")
            if separator and name in extensions:
                current_extension = extensions[name]
                fields["extensions"][current_extension] = {
                    "critical": value.strip() == "critical", "value": [],
                }
                continue
            if line:
                raise ValueError(f"unknown certificate metadata line in {item}")
        if any(fields[name] is None for name in ("namespace", "resource", "key", "certificate_index",
                                                  "subject", "issuer", "serial", "not_before",
                                                  "not_after", "sha256_fingerprint")):
            raise ValueError(f"incomplete certificate metadata in {item}")
        if fields["namespace"] != namespace:
            raise ValueError(f"certificate namespace does not match in {item}")
        fields["path"] = str(item)
        certificates.append(enrich_certificate(fields))
    unique_certificates = deduplicate_certificates(certificates)
    quantum_counts = {}
    legacy_counts = {}
    algorithm_counts = {}
    for certificate in unique_certificates:
        quantum = certificate["quantum_assessment"]["classification"]
        legacy = certificate["legacy_assessment"]["classification"]
        algorithm = certificate["cryptographic_metadata"]["public_key_algorithm"]
        quantum_counts[quantum] = quantum_counts.get(quantum, 0) + 1
        legacy_counts[legacy] = legacy_counts.get(legacy, 0) + 1
        algorithm_counts[algorithm] = algorithm_counts.get(algorithm, 0) + 1
    total = len(unique_certificates)
    identified = sum(
        1 for certificate in unique_certificates
        if certificate["cryptographic_metadata"]["public_key_algorithm"] != "UNKNOWN"
    )
    return {
        "status": "collected",
        "certificates": certificates,
        "unique_certificates": unique_certificates,
        "duplicate_certificate_count": len(certificates) - len(unique_certificates),
        "collection_timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "assessment_engine_version": ASSESSMENT_ENGINE_VERSION,
        "cryptographic_rules_version": CRYPTOGRAPHIC_RULES_VERSION,
        "summary": {
            "total_certificates": total,
            "valid_certificates": sum(c["validity"]["is_valid"] for c in unique_certificates),
            "expired_certificates": sum(c["validity"]["is_expired"] for c in unique_certificates),
            "expiring_within_7_days": sum(c["validity"]["expiration_status"] == "EXPIRING_CRITICAL" for c in unique_certificates),
            "expiring_within_30_days": sum(c["validity"]["expiration_status"] in ("EXPIRING_CRITICAL", "EXPIRING_HIGH") for c in unique_certificates),
            "expiring_within_60_days": sum(c["validity"]["expiration_status"] in ("EXPIRING_CRITICAL", "EXPIRING_HIGH", "EXPIRING_MEDIUM") for c in unique_certificates),
            "expiring_within_90_days": sum(c["validity"]["expiration_status"] in ("EXPIRING_CRITICAL", "EXPIRING_HIGH", "EXPIRING_MEDIUM", "EXPIRING_LOW") for c in unique_certificates),
            "legacy_certificates": sum(c["legacy_assessment"]["classification"] != "NOT_LEGACY" for c in unique_certificates),
            "quantum_vulnerable_certificates": quantum_counts.get("QUANTUM_VULNERABLE", 0),
            "quantum_safe_certificates": quantum_counts.get("QUANTUM_SAFE", 0),
            "hybrid_certificates": quantum_counts.get("QUANTUM_HYBRID", 0),
            "unknown_certificates": quantum_counts.get("QUANTUM_UNKNOWN", 0),
            "algorithm_identification_percent": round(100 * identified / total, 1) if total else 0.0,
            "validated_chain_percent": 0.0,
            "grouped_by_algorithm": algorithm_counts,
            "grouped_by_quantum_classification": quantum_counts,
            "grouped_by_legacy_classification": legacy_counts,
        },
    }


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


def readiness_summary(evidence, routes, pods):
    reported_passes = {
        record["category"] for record in evidence
        if record["category"] in REQUIRED_READINESS_VALIDATIONS and record["status"] == "passed"
    }
    unreported_or_unpassed = [
        category for category in REQUIRED_READINESS_VALIDATIONS if category not in reported_passes
    ]
    hndl_declaration_provided = any(
        resource["hndl_declarations"][source] is not None
        and any(value is not None for value in resource["hndl_declarations"][source].values())
        for resource in (*routes, *pods)
        for source in ("annotations", "operator_file")
    )
    hndl_evidence_provided = any(record["category"] == "hndl" for record in evidence)
    return {
        "status": "insufficient_metadata" if unreported_or_unpassed else "operator_reported_validations_complete",
        "required_validation_coverage_percent": round(
            100 * len(reported_passes) / len(REQUIRED_READINESS_VALIDATIONS), 1,
        ),
        "required_validations": list(REQUIRED_READINESS_VALIDATIONS),
        "operator_reported_passes": [
            category for category in REQUIRED_READINESS_VALIDATIONS if category in reported_passes
        ],
        "unreported_or_unpassed": unreported_or_unpassed,
        "evidence_independently_verified": False,
        "readiness_assessed": False,
        "hndl": {
            "status": "operator_evidence_provided"
            if hndl_declaration_provided or hndl_evidence_provided else "not_assessed",
            "sensitivity_inferred_from_certificate_metadata": False,
        },
    }


def workload_associations(namespace, routes, pods, certificates):
    route_names = {route["metadata"]["name"] for route in routes}
    pod_secret_references = {}
    pod_configmap_references = {}
    for pod in pods:
        pod_name = pod["metadata"]["name"]
        spec = pod.get("spec") or {}
        for volume in spec.get("volumes") or []:
            secret = volume.get("secret") or {}
            if secret.get("secretName"):
                pod_secret_references.setdefault(secret["secretName"], set()).add(pod_name)
            configmap = volume.get("configmap") or {}
            if configmap.get("name"):
                pod_configmap_references.setdefault(configmap["name"], set()).add(pod_name)
        for container_key in ("containers", "initContainers", "ephemeralContainers"):
            for container in spec.get(container_key) or []:
                for env in container.get("env") or []:
                    value_from = env.get("valueFrom") or {}
                    secret_ref = value_from.get("secretKeyRef") or {}
                    if secret_ref.get("name"):
                        pod_secret_references.setdefault(secret_ref["name"], set()).add(pod_name)
                    configmap_ref = value_from.get("configMapKeyRef") or {}
                    if configmap_ref.get("name"):
                        pod_configmap_references.setdefault(configmap_ref["name"], set()).add(pod_name)
                for env_from in container.get("envFrom") or []:
                    secret_ref = env_from.get("secretRef") or {}
                    if secret_ref.get("name"):
                        pod_secret_references.setdefault(secret_ref["name"], set()).add(pod_name)
                    configmap_ref = env_from.get("configMapRef") or {}
                    if configmap_ref.get("name"):
                        pod_configmap_references.setdefault(configmap_ref["name"], set()).add(pod_name)

    for certificate in certificates:
        source = certificate.get("certificate_source") or {}
        associations = []
        sources = certificate.get("sources") or [source]
        for source in sources:
            kind = source.get("resource_kind")
            name = source.get("resource_name")
            if kind == "routes" and name in route_names:
                associations.append({
                    "namespace": namespace,
                    "resource_kind": "route",
                    "resource_name": name,
                    "association_type": "configured_in_route",
                    "evidence": "Route manifest contains TLS certificate metadata",
                    "inferred": False,
                })
            if kind == "secrets":
                for pod_name in sorted(pod_secret_references.get(name, ())):
                    associations.append({
                        "namespace": namespace,
                        "resource_kind": "pod",
                        "resource_name": pod_name,
                        "association_type": "secret_referenced_by_pod",
                        "evidence": f"Pod manifest references Secret/{name}",
                        "inferred": False,
                    })
            if kind == "configmaps":
                for pod_name in sorted(pod_configmap_references.get(name, ())):
                    associations.append({
                        "namespace": namespace,
                        "resource_kind": "pod",
                        "resource_name": pod_name,
                        "association_type": "configmap_referenced_by_pod",
                        "evidence": f"Pod manifest references ConfigMap/{name}",
                        "inferred": False,
                    })
        certificate["workload_associations"] = associations


def configured_tls_ca():
    ca_file = os.environ.get("HARVESTER_TLS_CA_FILE")
    if ca_file and not Path(ca_file).is_file():
        raise ValueError("configured TLS CA bundle is not a file")
    return ca_file


def allow_unverified_tls_probe():
    value = os.environ.get("HARVESTER_TLS_ALLOW_UNVERIFIED", "false").lower()
    if value not in ("true", "false"):
        raise ValueError("HARVESTER_TLS_ALLOW_UNVERIFIED must be true or false")
    return value == "true"


def _probe_tls(host, port, verify):
    if not isinstance(host, str) or not HOSTNAME.fullmatch(host):
        return {"status": "invalid_host", "protocol": None, "cipher": None, "key_exchange": None,
                "verification_error": None, "failure_reason": None}
    command = ["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host,
               "-verify_hostname", host, "-brief"]
    if verify:
        command.append("-verify_return_error")
    ca_file = configured_tls_ca()
    try:
        with ExitStack() as stack:
            if ca_file:
                default_paths = ssl.get_default_verify_paths()
                bundle = stack.enter_context(tempfile.NamedTemporaryFile(mode="w+b"))
                for source_path in (default_paths.cafile, ca_file):
                    if source_path:
                        with open(source_path, "rb") as source:
                            shutil.copyfileobj(source, bundle)
                        bundle.write(b"\n")
                bundle.flush()
                command.extend(["-CAfile", bundle.name])
                if default_paths.capath:
                    command.extend(["-CApath", default_paths.capath])
            result = subprocess.run(
                command,
                input="", capture_output=True, text=True, timeout=10,
            )
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "protocol": None, "cipher": None, "key_exchange": None,
                "verification_error": None, "failure_reason": "TLS probe timed out"}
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
    verification_error = fields.get("Verification error")
    if not verification_error:
        match = re.search(r"^verify error:num=\d+:([^\r\n]+)", output, re.MULTILINE)
        if match:
            verification_error = match.group(1).strip()
    failure_reason = verification_error
    if result.returncode and not failure_reason:
        failure_reason = next(
            (
                line.strip()[:500]
                for line in reversed(output.splitlines())
                if re.search(r"connect:|error:|failed|refused|unreachable|timed out", line, re.I)
            ),
            None,
        )
    return {
        "status": ("verified" if verify else "unverified") if result.returncode == 0
                  else "handshake_or_verification_failed",
        "protocol": fields.get("Protocol version"),
        "cipher": fields.get("Ciphersuite"),
        "key_exchange": negotiated_group or fields.get("Server Temp Key") or fields.get("Peer Temp Key"),
        "verification_error": verification_error,
        "failure_reason": failure_reason,
    }


def probe_tls(host, port=443):
    allow_unverified = allow_unverified_tls_probe()
    observation = _probe_tls(host, port, verify=True)
    if (allow_unverified and observation["status"] == "handshake_or_verification_failed"
            and observation["verification_error"]):
        unverified_observation = _probe_tls(host, port, verify=False)
        observation["unverified_observation"] = unverified_observation
        if unverified_observation["status"] == "unverified":
            observation["status"] = "unverified"
            for field in ("protocol", "cipher", "key_exchange"):
                observation[field] = unverified_observation[field]
    return observation


def collect(namespace, declarations, active, evidence=None, certificates=None):
    declared = evidence if evidence is not None else []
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
    if certificates is not None:
        certificate_items = certificates.get("certificates", []) if isinstance(certificates, dict) else []
        workload_associations(namespace, routes, pods, certificate_items)
        unique_items = certificates.get("unique_certificates", []) if isinstance(certificates, dict) else []
        workload_associations(namespace, routes, pods, unique_items)
    unused = set(declarations) - used
    if unused:
        raise ValueError("declarations refer to resources not found: " +
                         ", ".join(f"{kind}/{name}" for kind, name in sorted(unused)))
    if active:
        for route, evidence in zip(routes, route_evidence):
            if (route.get("spec") or {}).get("tls"):
                evidence["tls_observation"] = probe_tls(evidence["host"])
                probe_failed |= evidence["tls_observation"]["status"] not in (
                    "verified", "unverified",
                )
    observations = [route["tls_observation"] for route in route_evidence if route["tls_observation"] is not None]
    verified = sum(observation["status"] == "verified" for observation in observations)
    unverified = sum(observation["status"] == "unverified" for observation in observations)
    failed = len(observations) - verified - unverified
    if not active:
        probe_status = "disabled"
    elif not observations:
        probe_status = "no_tls_routes"
    elif probe_failed:
        probe_status = "incomplete"
    else:
        probe_status = "completed"
    openssl_version = None
    if active:
        openssl_version = subprocess.run(
            ["openssl", "version"], check=True, capture_output=True, text=True,
        ).stdout.strip()
    return {
        "schema_version": 4,
        "namespace": namespace,
        "collected_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "tls_probe_enabled": active,
        "tls_probe_summary": {
            "status": probe_status,
            "eligible": sum(bool((route.get("spec") or {}).get("tls")) for route in routes),
            "attempted": sum(observation["status"] != "invalid_host" for observation in observations),
            "verified": verified,
            "unverified": unverified,
            "failed": failed,
        },
        "tls_client": openssl_version,
        "certificate_evidence": certificates if certificates is not None else {
            "status": "not_collected", "certificates": [],
        },
        "declared_evidence": declared,
        "declared_evidence_coverage": {
            category: "provided" if any(item["category"] == category for item in declared)
            else "not_provided" for category in EVIDENCE_CATEGORIES
        },
        "readiness_summary": readiness_summary(declared, route_evidence, pod_evidence),
        "limitations": [
            "One local TLS client probes each TLS route; not a compatibility or PQC assessment.",
            "Image identifiers do not establish application or TLS library versions.",
            "HNDL declarations are operator-provided evidence, not inferred risk.",
            "Declared evidence and its status are operator assertions, not independently verified.",
            "Declared evidence coverage indicates presence only, not completeness or readiness.",
            "Required validation coverage counts operator-reported passed categories only and does not establish readiness.",
        ],
        "routes": route_evidence,
        "pods": pod_evidence,
    }, probe_failed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-n", "--namespace", required=True)
    parser.add_argument("-o", "--output-dir", default="/app/data/assessment")
    parser.add_argument("--hndl-file", help="JSON file of operator declarations for this namespace")
    parser.add_argument("--evidence-file", help="JSON file of operator evidence for this namespace")
    parser.add_argument("--certificates-run", help="certificate metadata run directory to include")
    probes = parser.add_mutually_exclusive_group()
    probes.add_argument("--probe-routes", dest="probe_routes", action="store_true",
                        help="actively test TLS routes on port 443 (default)")
    probes.add_argument("--no-probe-routes", dest="probe_routes", action="store_false",
                        help="disable active TLS probes")
    parser.set_defaults(probe_routes=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", args.namespace):
        parser.error("invalid namespace")
    try:
        if args.probe_routes:
            configured_tls_ca()
            allow_unverified_tls_probe()
        declarations = load_declarations(args.hndl_file)
        evidence = load_evidence(args.evidence_file, args.namespace)
        certificates = certificate_evidence(args.certificates_run, args.namespace)
        report, probe_failed = collect(args.namespace, declarations, args.probe_routes, evidence, certificates)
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
            print(
                "WARNING: one or more TLS probes failed; evidence is incomplete",
                file=sys.stderr,
            )
            return 2
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: quantum metadata collection failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    if __package__:
        from .collection_metadata import standalone
    else:
        from collection_metadata import standalone
    status = standalone()
    sys.exit(main() if status is None else status)
