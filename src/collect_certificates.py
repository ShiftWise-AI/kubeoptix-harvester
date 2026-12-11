#!/usr/bin/env python3
"""Collect public certificate metadata without persisting resource contents."""

import base64
import binascii
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Optional, Union

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, rsa
from cryptography.x509.oid import ExtensionOID
from pydantic import BaseModel, Field


PEM_CERT = re.compile(
    rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.DOTALL
)
PLATFORM_CONFIGMAPS = {"openshift-service-ca.crt", "kube-root-ca.crt"}
RESOURCE_TYPES = ("secrets", "configmaps", "routes")
NS_RE = re.compile(r"^[a-z0-9](?:[-a-z0-9.]*[a-z0-9])?$")
PQC_ALGORITHM_OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
    "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
    "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
    "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
    "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
    "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
    "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
    "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
    "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
    "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
    "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
    "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
}


class Extension(BaseModel):
    value: tuple[str, ...] = ()


class CertificateRecord(BaseModel):
    namespace: str
    resource: str
    key: str
    certificate_index: int
    subject: Optional[str] = None
    issuer: Optional[str] = None
    serial: Optional[str] = None
    not_before: Optional[str] = None
    not_after: Optional[str] = None
    sha256_fingerprint: Optional[str] = None
    signature_algorithm: Optional[str] = None
    public_key_algorithm: Optional[str] = None
    public_key_details: Optional[str] = None
    public_key_curve: Optional[str] = None
    certificate_version: Optional[Union[str, int]] = None
    public_key_oid: Optional[str] = None
    signature_algorithm_oid: Optional[str] = None
    certificate_format: Optional[str] = None
    certificate_source: Optional[dict[str, Any]] = None
    validity: dict[str, Any] = Field(default_factory=dict)
    cryptographic_metadata: dict[str, Any] = Field(default_factory=dict)
    quantum_assessment: dict[str, Any] = Field(default_factory=dict)
    legacy_assessment: dict[str, Any] = Field(default_factory=dict)
    chain_metadata: dict[str, Any] = Field(default_factory=dict)
    extensions: dict[str, Extension] = Field(default_factory=dict)


class Observation(BaseModel):
    status: str
    protocol: Optional[str] = None
    cipher: Optional[str] = None
    key_exchange: Optional[str] = None
    verification_error: Optional[str] = None


class DeclarationValues(BaseModel):
    data_classification: Optional[str] = None
    confidentiality_years: Optional[int] = None


class Declarations(BaseModel):
    annotations: Optional[DeclarationValues] = None
    operator_file: Optional[DeclarationValues] = None


class RouteEvidence(BaseModel):
    name: str
    host: Optional[str] = None
    tls_termination: Optional[str] = None
    hndl_declarations: Optional[Declarations] = None
    tls_observation: Optional[Observation] = None


class ContainerEvidence(BaseModel):
    name: str
    type: Optional[str] = None
    image: Optional[str] = None
    image_id: Optional[str] = None


class PodEvidence(BaseModel):
    name: str
    containers: tuple[ContainerEvidence, ...] = ()
    hndl_declarations: Optional[Declarations] = None


class DeclaredEvidence(BaseModel):
    category: str
    subject: str
    status: str
    source: str
    observed_at: str
    details: dict[str, Any] = Field(default_factory=dict)
    references: tuple[str, ...] = ()


class ProbeSummary(BaseModel):
    status: str
    eligible: Optional[int] = None
    attempted: Optional[int] = None
    verified: Optional[int] = None
    failed: Optional[int] = None


class RetainedSnapshot(BaseModel):
    tls_probe_enabled: Optional[bool] = None
    readiness_summary: dict[str, Any] = Field(default_factory=dict)
    limitations: tuple[str, ...] = ()
    routes: tuple[RouteEvidence, ...] = ()
    pods: tuple[PodEvidence, ...] = ()
    tls_client: Optional[str] = None
    tls_probe_summary: Optional[ProbeSummary] = None
    declared_evidence: tuple[DeclaredEvidence, ...] = ()
    declared_evidence_coverage: dict[str, str] = Field(default_factory=dict)


def timestamp(value):
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_timestamp(value):
    if not isinstance(value, str):
        raise ValueError("timestamp must be a string")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.utcoffset() is None:
        raise ValueError("timestamp must have a timezone")
    return parsed.astimezone(timezone.utc)


def validate_snapshot(path, namespace):
    with path.open(encoding="utf-8") as stream:
        data = json.load(stream)
    if not isinstance(data, dict) or data.get("schema_version") not in (2, 3):
        raise ValueError("invalid schema")
    if data.get("namespace") != namespace:
        raise ValueError("namespace mismatch")
    RetainedSnapshot.model_validate(data)
    collected = parse_timestamp(data.get("collected_at"))
    evidence = data.get("certificate_evidence")
    if not isinstance(evidence, dict) or evidence.get("status") not in ("collected", "not_collected"):
        raise ValueError("invalid certificate status")
    records = evidence.get("certificates", [])
    if not isinstance(records, list) or (evidence["status"] == "not_collected" and records):
        raise ValueError("invalid certificate list")
    for record in records:
        CertificateRecord.model_validate(record)
        if not isinstance(record, dict) or record.get("namespace") != namespace:
            raise ValueError("invalid certificate namespace")
        resource, key, index = record.get("resource"), record.get("key"), record.get("certificate_index")
        if not isinstance(resource, str) or "/" not in resource or not resource.partition("/")[2]:
            raise ValueError("invalid certificate resource")
        if not isinstance(key, str) or not isinstance(index, int) or isinstance(index, bool) or index < 1:
            raise ValueError("invalid certificate identifier")
        for field in ("cryptographic_metadata", "validity", "chain_metadata", "extensions"):
            if field in record and not isinstance(record[field], dict):
                raise ValueError("invalid certificate metadata")
        crypto = record.get("cryptographic_metadata", {})
        for field in ("public_key_algorithm", "signature_algorithm", "named_curve",
                      "signature_hash_algorithm", "public_key_oid", "signature_algorithm_oid"):
            if crypto.get(field) is not None and not isinstance(crypto[field], str):
                raise ValueError("invalid cryptographic metadata")
        size = crypto.get("public_key_size")
        if size is not None and (not isinstance(size, int) or isinstance(size, bool)):
            raise ValueError("invalid public key size")
        self_signed = record.get("chain_metadata", {}).get("is_self_signed")
        if self_signed is not None and not isinstance(self_signed, bool):
            raise ValueError("invalid chain metadata")
        for field in ("not_before", "not_after"):
            value = record.get(field) or record.get("validity", {}).get(field)
            if value:
                try:
                    datetime.fromisoformat(value.replace("Z", "+00:00"))
                except (AttributeError, TypeError, ValueError):
                    datetime.strptime(str(value), "%b %d %H:%M:%S %Y %Z")
        for extension in record.get("extensions", {}).values():
            if not isinstance(extension, dict) or not isinstance(extension.get("value", []), list):
                raise ValueError("invalid extension")
    if not isinstance(data.get("limitations", []), list) or any(
        not isinstance(item, str) for item in data.get("limitations", [])
    ):
        raise ValueError("invalid limitations")
    return collected


def get_resources(kind, namespace):
    result = subprocess.run(
        ["oc", "get", "routes.route.openshift.io" if kind == "routes" else kind,
         "-n", namespace, "-o", "json"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    if result.returncode:
        raise ValueError("resource request failed")
    data = json.loads(result.stdout)
    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        raise ValueError("invalid resource list")
    return data["items"]


def resource_values(kind, item):
    if kind == "routes":
        spec = item.get("spec") or {}
        if not isinstance(spec, dict):
            raise ValueError("invalid route spec")
        tls = spec.get("tls") or {}
        if not isinstance(tls, dict):
            raise ValueError("invalid route TLS")
        for key in ("certificate", "caCertificate", "destinationCACertificate"):
            if tls.get(key):
                yield key, tls[key].encode("utf-8")
        return
    fields = ("data",) if kind == "secrets" else ("data", "binaryData")
    for field in fields:
        values = item.get(field) or {}
        if not isinstance(values, dict):
            raise ValueError("invalid resource data")
        for key, value in values.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise ValueError("invalid resource value")
            if kind == "secrets" or field == "binaryData":
                try:
                    value = base64.b64decode(value, validate=True)
                except (ValueError, binascii.Error) as exc:
                    raise ValueError("invalid encoded resource value") from exc
            else:
                value = value.encode("utf-8")
            yield key, value


def get_extension(cert, oid):
    try:
        return cert.extensions.get_extension_for_oid(oid).value
    except x509.ExtensionNotFound:
        return None


def algorithm_name(oid):
    name = PQC_ALGORITHM_OIDS.get(oid.dotted_string) or oid._name
    return name if name != "Unknown OID" else None


def public_key_algorithm(public_key, oid):
    if isinstance(public_key, rsa.RSAPublicKey):
        return "RSA"
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return "EC"
    if isinstance(public_key, dsa.DSAPublicKey):
        return "DSA"
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return "Ed25519"
    if isinstance(public_key, ed448.Ed448PublicKey):
        return "Ed448"
    return algorithm_name(oid)


def certificate_metadata(cert, namespace, resource, key, index, cert_format):
    try:
        public_key = cert.public_key()
    except UnsupportedAlgorithm:
        public_key = None
    algorithm = public_key_algorithm(public_key, cert.public_key_algorithm_oid)
    try:
        signature_hash = cert.signature_hash_algorithm
    except UnsupportedAlgorithm:
        signature_hash = None
    try:
        cert.verify_directly_issued_by(cert)
        self_signed = True
    except (ValueError, InvalidSignature):
        self_signed = False
    except UnsupportedAlgorithm:
        self_signed = None
    extensions = {}
    san = get_extension(cert, ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
    if san is not None:
        names = []
        for entry in san:
            if isinstance(entry, x509.DNSName):
                names.append("DNS:" + entry.value)
            elif isinstance(entry, x509.IPAddress):
                names.append("IP Address:" + str(entry.value))
            elif isinstance(entry, x509.RFC822Name):
                names.append("email:" + entry.value)
            elif isinstance(entry, x509.UniformResourceIdentifier):
                names.append("URI:" + entry.value)
            elif isinstance(entry, x509.DirectoryName):
                names.append("DirName:" + entry.value.rfc4514_string())
            elif isinstance(entry, x509.RegisteredID):
                names.append("Registered ID:" + entry.value.dotted_string)
        extensions["subject_alternative_name"] = {"value": names}
    constraints = get_extension(cert, ExtensionOID.BASIC_CONSTRAINTS)
    if constraints is not None:
        values = ["CA:TRUE" if constraints.ca else "CA:FALSE"]
        if constraints.path_length is not None:
            values.append("pathlen:" + str(constraints.path_length))
        extensions["basic_constraints"] = {"value": values}
    usage = get_extension(cert, ExtensionOID.KEY_USAGE)
    if usage is not None:
        flags = (("digital_signature", "Digital Signature"), ("content_commitment", "Non Repudiation"),
                 ("key_encipherment", "Key Encipherment"), ("data_encipherment", "Data Encipherment"),
                 ("key_agreement", "Key Agreement"), ("key_cert_sign", "Certificate Sign"),
                 ("crl_sign", "CRL Sign"))
        values = [label for attr, label in flags if getattr(usage, attr)]
        if usage.key_agreement:
            values += [label for attr, label in (("encipher_only", "Encipher Only"),
                                                   ("decipher_only", "Decipher Only")) if getattr(usage, attr)]
        extensions["key_usage"] = {"value": values}
    extended = get_extension(cert, ExtensionOID.EXTENDED_KEY_USAGE)
    if extended is not None:
        names = {"1.3.6.1.5.5.7.3.1": "TLS Web Server Authentication",
                 "1.3.6.1.5.5.7.3.2": "TLS Web Client Authentication"}
        extensions["extended_key_usage"] = {
            "value": [names.get(oid.dotted_string, oid.dotted_string) for oid in extended]
        }
    return {
        "namespace": namespace, "resource": resource, "key": key, "certificate_index": index,
        "subject": cert.subject.rfc4514_string(), "issuer": cert.issuer.rfc4514_string(),
        "serial": format(cert.serial_number, "X"), "not_before": timestamp(cert.not_valid_before_utc),
        "not_after": timestamp(cert.not_valid_after_utc),
        "sha256_fingerprint": ":".join(f"{byte:02X}" for byte in cert.fingerprint(hashes.SHA256())),
        "certificate_format": cert_format, "public_key_oid": cert.public_key_algorithm_oid.dotted_string,
        "signature_algorithm_oid": cert.signature_algorithm_oid.dotted_string,
        "cryptographic_metadata": {
            "public_key_algorithm": algorithm, "public_key_size": getattr(public_key, "key_size", None),
            "named_curve": public_key.curve.name if isinstance(public_key, ec.EllipticCurvePublicKey) else None,
            "signature_algorithm": algorithm_name(cert.signature_algorithm_oid),
            "signature_hash_algorithm": (
                re.sub(r"^SHA(?=1$|2\d+$|5\d+$)", "SHA-", signature_hash.name.upper())
                if signature_hash else None
            ),
        },
        "chain_metadata": {"is_self_signed": self_signed, "chain_validation_status": "unknown"},
        "extensions": extensions,
    }


def collect(namespace):
    records = []
    limitations = []
    for kind in RESOURCE_TYPES:
        try:
            items = get_resources(kind, namespace)
        except (OSError, UnicodeError, ValueError):
            limitations.append(f"Could not read {kind}; certificate inventory is incomplete.")
            continue
        try:
            for item in items:
                if not isinstance(item, dict):
                    raise ValueError("invalid resource")
                name = item["metadata"]["name"]
                if not isinstance(name, str) or not name:
                    raise ValueError("invalid resource name")
                if kind == "configmaps" and name in PLATFORM_CONFIGMAPS:
                    continue
                for key, value in resource_values(kind, item):
                    blocks = PEM_CERT.findall(value)
                    if b"-----BEGIN CERTIFICATE-----" in value and (
                        not blocks or value.count(b"-----BEGIN CERTIFICATE-----") != len(blocks)
                    ):
                        raise ValueError("malformed certificate chain")
                    for index, block in enumerate(blocks, 1):
                        cert = x509.load_pem_x509_certificate(block)
                        records.append(certificate_metadata(cert, namespace, f"{kind}/{name}", key, index, "PEM"))
                    if not blocks and value.startswith(b"\x30"):
                        try:
                            cert = x509.load_der_x509_certificate(value)
                        except ValueError:
                            continue
                        records.append(certificate_metadata(cert, namespace, f"{kind}/{name}", key, 1, "DER"))
        except (KeyError, AttributeError, TypeError, UnicodeError, ValueError,
                UnsupportedAlgorithm, x509.DuplicateExtension, x509.UnsupportedGeneralNameType):
            limitations.append(f"Could not process {kind}; certificate inventory is incomplete.")
    if limitations:
        return {"status": "not_collected", "certificates": []}, limitations
    return {"status": "collected", "certificates": records}, []


def write_snapshot(namespace, root, evidence, limitations):
    directory = root / namespace / "resources" / "quantum-metadata"
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / ".collector.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        times = []
        for path in directory.glob("run-*/evidence.json"):
            try:
                times.append(validate_snapshot(path, namespace))
            except (OSError, UnicodeError, json.JSONDecodeError, ValueError, TypeError) as exc:
                raise ValueError("A retained certificate snapshot is invalid; collection was not published") from exc
        if times and times.count(max(times)) > 1:
            raise ValueError("Retained certificate snapshots have ambiguous latest timestamps")
        now = datetime.now(timezone.utc)
        if times:
            now = max(now, max(times) + timedelta(microseconds=1))
        data = {"schema_version": 3, "namespace": namespace, "collected_at": timestamp(now),
                "certificate_evidence": evidence, "limitations": limitations}
        run = directory / f"run-{uuid.uuid4().hex}"
        run.mkdir(mode=0o700)
        fd, tmp = tempfile.mkstemp(prefix=".evidence-", dir=run)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(data, stream, ensure_ascii=True, indent=2)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            validate_snapshot(Path(tmp), namespace)
            os.replace(tmp, run / "evidence.json")
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        return run / "evidence.json"


def main():
    if len(sys.argv) != 2 or not NS_RE.fullmatch(sys.argv[1]):
        print("ERROR: A valid namespace is required", file=sys.stderr)
        return 1
    namespace = sys.argv[1]
    evidence, limitations = collect(namespace)
    try:
        path = write_snapshot(namespace, Path(os.environ.get("KUBEOPTIX_METADATA_DIR", "/app/data/assessment")),
                              evidence, limitations)
    except (OSError, ValueError, OverflowError):
        print("ERROR: Could not publish certificate snapshot; check retained snapshots and storage", file=sys.stderr)
        return 1
    for limitation in limitations:
        print(f"ERROR: {limitation}", file=sys.stderr)
    print(f"Certificate metadata snapshot written: {path}")
    return 1 if limitations else 0


if __name__ == "__main__":
    sys.exit(main())
