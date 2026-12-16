#!/usr/bin/env python3
"""Certificate validity, legacy and quantum-resistance assessment."""

from datetime import datetime, timezone
from hashlib import sha256
import re
from typing import Iterable


ASSESSMENT_ENGINE_VERSION = "1.0.0"
CRYPTOGRAPHIC_RULES_VERSION = "1.0.0"

PQC_SIGNATURE_ALGORITHMS = (
    "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
    "SLH-DSA", "SLH-DSA-SHA2", "SLH-DSA-SHAKE",
    "LMS", "HSS", "XMSS", "XMSS-MT",
)
PQC_KEM_ALGORITHMS = ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")
TRADITIONAL_PUBLIC_KEY_ALGORITHMS = (
    "RSA", "DSA", "DH", "ECDH", "ECDSA",
    "ED25519", "ED448", "X25519", "X448",
)
DEPRECATED_CURVES = {
    "secp112r1", "secp128r1", "secp160k1", "secp160r1", "secp192r1",
    "sect163k1", "sect163r1", "prime192v1",
}


def parse_openssl_datetime(value):
    if not isinstance(value, str) or not value or value.lower() in ("not collected", "unknown"):
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%Y-%m-%d %H:%M:%SZ", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            parsed = datetime.strptime(value, fmt)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed
        except ValueError:
            continue
    return None


def normalize_algorithm(value):
    if not isinstance(value, str) or not value.strip():
        return None
    normalized = re.sub(r"[\s_-]+", "-", value.strip().upper())
    normalized = normalized.replace("WITH-", "WITH")
    aliases = {
        "ED25519": "Ed25519",
        "ED448": "Ed448",
        "ECDSA-WITH-SHA256": "ECDSA",
        "RSA-WITH-SHA256": "RSA",
        "RSAENCRYPTION": "RSA",
        "EC": "ECDSA",
        "ID-ECPUBLICKEY": "ECDSA",
        "DSAENCRYPTION": "DSA",
    }
    if normalized in aliases:
        return aliases[normalized]
    if normalized.startswith("ECDSA"):
        return "ECDSA"
    if normalized.startswith("RSA"):
        return "RSA"
    if normalized.startswith("DSA"):
        return "DSA"
    if normalized.startswith("ML-DSA"):
        return normalized
    if normalized.startswith("SLH-DSA"):
        return "SLH-DSA"
    if normalized.startswith("XMSS"):
        return normalized
    if normalized.startswith("ML-KEM"):
        return normalized
    return value.strip()


def parse_key_size(value):
    if not isinstance(value, str):
        return None
    match = re.search(r"(\d+)\s*bit", value, re.IGNORECASE)
    return int(match.group(1)) if match else None


def validity_assessment(fields, now=None, thresholds=None):
    thresholds = thresholds or (7, 30, 60, 90)
    now = now or datetime.now(timezone.utc)
    not_before = parse_openssl_datetime(fields.get("not_before"))
    not_after = parse_openssl_datetime(fields.get("not_after"))
    if not_before is not None and now < not_before:
        status = "NOT_YET_VALID"
        is_valid = False
        is_not_yet_valid = True
        is_expired = False
    elif not_after is not None and now > not_after:
        status = "EXPIRED"
        is_valid = False
        is_not_yet_valid = False
        is_expired = True
    else:
        is_valid = not_before is not None and not_after is not None
        is_not_yet_valid = False
        is_expired = False
        if not_after is None:
            status = "UNKNOWN"
        else:
            days = (not_after - now).total_seconds() / 86400
            if days <= thresholds[0]:
                status = "EXPIRING_CRITICAL"
            elif days <= thresholds[1]:
                status = "EXPIRING_HIGH"
            elif days <= thresholds[2]:
                status = "EXPIRING_MEDIUM"
            elif days <= thresholds[3]:
                status = "EXPIRING_LOW"
            else:
                status = "VALID"
    days_until = None
    if not_after is not None:
        days_until = int((not_after - now).total_seconds() // 86400)
    return {
        "not_before": not_before.isoformat() if not_before else None,
        "not_after": not_after.isoformat() if not_after else None,
        "issued_at": not_before.isoformat() if not_before else None,
        "expiration_date": not_after.isoformat() if not_after else None,
        "is_valid": is_valid,
        "is_expired": is_expired,
        "is_not_yet_valid": is_not_yet_valid,
        "days_until_expiration": days_until,
        "expiration_status": status,
        "thresholds_days": list(thresholds),
    }


def quantum_assessment(subject_algorithm, signature_algorithm, signature_hash=None):
    subject = normalize_algorithm(subject_algorithm) or "UNKNOWN"
    signature = normalize_algorithm(signature_algorithm) or "UNKNOWN"
    hybrid = any(token in subject.upper() or token in signature.upper()
                 for token in ("HYBRID", "COMPOSITE"))
    subject_pqc = subject.upper().startswith(("ML-DSA", "SLH-DSA", "LMS", "HSS", "XMSS"))
    signature_pqc = signature.upper().startswith(("ML-DSA", "SLH-DSA", "LMS", "HSS", "XMSS"))
    if hybrid:
        classification = "QUANTUM_HYBRID"
        evidence = "Recognized hybrid construction identified"
        confidence = "medium"
    elif subject_pqc and signature_pqc:
        classification = "QUANTUM_SAFE"
        evidence = "Post-quantum subject public key and certificate signature identified"
        confidence = "high"
    elif subject_pqc or signature_pqc:
        classification = "QUANTUM_UNKNOWN"
        evidence = "PQC subject/signature composition is incomplete or cannot be independently verified"
        confidence = "low"
    elif subject.upper() in (item.upper() for item in TRADITIONAL_PUBLIC_KEY_ALGORITHMS):
        classification = "QUANTUM_VULNERABLE"
        evidence = f"Traditional subject public-key algorithm {subject} identified"
        confidence = "high"
    elif subject == "UNKNOWN" or signature == "UNKNOWN":
        classification = "QUANTUM_UNKNOWN"
        evidence = "Subject public-key or signature algorithm metadata is incomplete"
        confidence = "low"
    else:
        classification = "QUANTUM_UNKNOWN"
        evidence = f"Unsupported subject public-key algorithm or certificate profile: {subject}/{signature}"
        confidence = "low"
    return {
        "classification": classification,
        "subject_public_key_algorithm": subject,
        "certificate_signature_algorithm": signature,
        "signature_hash_algorithm": signature_hash,
        "issuer_public_key_algorithm": "UNKNOWN",
        "issuer_public_key_assessed": False,
        "certificate_level": True,
        "protocol_level_assessed": False,
        "mlkem_treated_as_signature": False,
        "confidence": confidence,
        "evidence": [evidence],
        "limitations": [
            "Issuer public-key metadata is not available from this local certificate record",
            "Certificate PQC status is independent from negotiated TLS protocol and key exchange",
        ],
    }


def legacy_assessment(fields, validity, public_key_size):
    algorithms = " ".join((
        str(fields.get("public_key_algorithm") or ""),
        str(fields.get("signature_algorithm") or ""),
        str(fields.get("public_key_curve") or ""),
    ))
    upper = algorithms.upper()
    findings = []
    classification = "NOT_LEGACY"
    if "MD5" in upper:
        classification = "LEGACY_CRITICAL"
        findings.append("MD5 signature algorithm identified")
    elif "SHA1" in upper or "SHA-1" in upper:
        classification = "LEGACY_HIGH"
        findings.append("SHA-1 signature algorithm identified")
    if public_key_size is not None and normalize_algorithm(fields.get("public_key_algorithm")) == "RSA" and public_key_size < 2048:
        classification = "LEGACY_CRITICAL"
        findings.append("RSA public key is smaller than 2048 bits")
    if "DSA" in upper:
        classification = "LEGACY_HIGH"
        findings.append("DSA key or signature configuration identified")
    curve = str(fields.get("public_key_curve") or "").strip().lower()
    if curve in DEPRECATED_CURVES:
        classification = "LEGACY_CRITICAL"
        findings.append(f"Deprecated elliptic curve identified: {curve}")
    if validity["expiration_status"] == "EXPIRED":
        if classification == "NOT_LEGACY":
            classification = "LEGACY_HIGH"
        findings.append("Certificate is expired")
    if validity["expiration_status"] == "NOT_YET_VALID":
        if classification == "NOT_LEGACY":
            classification = "LEGACY_MEDIUM"
        findings.append("Certificate is not yet valid")
    if not findings:
        return {
            "classification": classification,
            "findings": [],
            "confidence": "high",
            "evidence": ["No legacy rule matched the extracted metadata"],
        }
    return {
        "classification": classification,
        "findings": findings,
        "confidence": "high",
        "evidence": findings,
    }


def enrich_certificate(fields, now=None):
    public_key_algorithm_raw = fields.get("public_key_algorithm")
    signature_algorithm_raw = fields.get("signature_algorithm")
    public_key_algorithm = normalize_algorithm(public_key_algorithm_raw)
    normalized_signature_algorithm = normalize_algorithm(signature_algorithm_raw)
    public_key_size = parse_key_size(fields.get("public_key_details"))
    validity = validity_assessment(fields, now=now)
    sha = fields.get("sha256_fingerprint")
    if isinstance(sha, str):
        sha = sha.strip()
    identity = sha or sha256(
        json_identity(fields).encode("utf-8")
    ).hexdigest().upper()
    resource = str(fields.get("resource") or "")
    kind, separator, name = resource.partition("/")
    source = {
        "namespace": fields.get("namespace"),
        "resource_kind": kind if separator else None,
        "resource_name": name if separator else None,
        "key": fields.get("key"),
        "certificate_index": fields.get("certificate_index"),
        "path": fields.get("path"),
    }
    subject = fields.get("subject")
    common_name_match = re.search(r"(?:^|,)CN=([^,/]+)", subject or "")
    common_name = common_name_match.group(1) if common_name_match else None
    certificate_index = fields.get("certificate_index")
    return {
        **fields,
        "certificate_id": identity,
        "certificate_fingerprint_sha256": identity,
        "serial_number": fields.get("serial"),
        "common_name": common_name,
        "certificate_format": "PEM",
        "certificate_source": source,
        "certificate_version": fields.get("certificate_version"),
        "discovery_timestamp": (now or datetime.now(timezone.utc)).isoformat(),
        "assessment_timestamp": (now or datetime.now(timezone.utc)).isoformat(),
        "assessment_engine_version": ASSESSMENT_ENGINE_VERSION,
        "cryptographic_rules_version": CRYPTOGRAPHIC_RULES_VERSION,
        "validity": validity,
        "cryptographic_metadata": {
            "public_key_algorithm": public_key_algorithm,
            "public_key_size": public_key_size,
            "signature_algorithm": signature_algorithm_raw,
            "signature_hash_algorithm": signature_hash(signature_algorithm_raw),
            "named_curve": fields.get("public_key_curve"),
            "public_key_oid": fields.get("public_key_oid"),
            "signature_algorithm_oid": fields.get("signature_algorithm_oid"),
            "key_usage": fields.get("extensions", {}).get("key_usage", {}).get("value"),
            "extended_key_usage": fields.get("extensions", {}).get("extended_key_usage", {}).get("value"),
            "certificate_authority": fields.get("extensions", {}).get("basic_constraints", {}).get("value"),
            "path_length_constraint": None,
        },
        "quantum_assessment": quantum_assessment(
            public_key_algorithm_raw,
            signature_algorithm_raw,
            signature_hash(signature_algorithm_raw),
        ),
        "legacy_assessment": legacy_assessment(fields, validity, public_key_size),
        "workload_associations": [],
        "chain_metadata": {
            "is_self_signed": subject == fields.get("issuer"),
            "certificate_chain_available": isinstance(certificate_index, int) and certificate_index > 1,
            "chain_length": certificate_index if isinstance(certificate_index, int) and certificate_index > 1 else 1,
            "root_ca_subject": None,
            "intermediate_ca_subjects": [],
            "chain_validation_status": "unknown",
            "chain_validation_error": "Issuer-chain validation requires issuer certificates",
        },
    }


def signature_hash(signature_algorithm):
    if not isinstance(signature_algorithm, str):
        return None
    upper = signature_algorithm.upper()
    mapping = (
        ("SHA512", "SHA-512"), ("SHA384", "SHA-384"),
        ("SHA256", "SHA-256"), ("SHA224", "SHA-224"),
        ("SHA1", "SHA-1"), ("MD5", "MD5"),
    )
    for name, normalized in mapping:
        if name in upper:
            return normalized
    return None


def json_identity(fields):
    return "|".join(
        str(fields.get(name) or "")
        for name in ("subject", "issuer", "serial", "not_before", "not_after")
    )


def deduplicate_certificates(certificates):
    deduplicated = {}
    source_priority = {"secrets": 3, "routes": 2, "configmaps": 1}
    comparable_fields = (
        "subject", "issuer", "serial", "not_before", "not_after",
        "public_key_algorithm", "public_key_details", "public_key_curve",
        "signature_algorithm", "public_key_oid", "signature_algorithm_oid", "extensions",
    )
    for certificate in certificates:
        identity = certificate["certificate_id"]
        if identity not in deduplicated:
            deduplicated[identity] = {**certificate, "sources": [certificate["certificate_source"]]}
            continue
        existing = deduplicated[identity]
        source = certificate["certificate_source"]
        differences = [field for field in comparable_fields
                       if existing.get(field) != certificate.get(field)]
        if differences:
            existing.setdefault("conflicts", []).append({
                "fields": differences,
                "sources": [existing["certificate_source"], source],
            })
        if source not in existing["sources"]:
            existing["sources"].append(source)
        existing_kind = str(existing.get("resource") or "").partition("/")[0]
        candidate_kind = str(certificate.get("resource") or "").partition("/")[0]
        if source_priority.get(candidate_kind, 0) > source_priority.get(existing_kind, 0):
            for key, value in certificate.items():
                if key not in ("sources", "conflicts"):
                    existing[key] = value
            existing["certificate_source"] = source
            existing["sources"] = list(existing["sources"])
    return list(deduplicated.values())
