import importlib.util
from datetime import datetime, timedelta, timezone
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "certificate_assessment",
    ROOT / "src/certificate_assessment.py",
)
assessment = importlib.util.module_from_spec(spec)
spec.loader.exec_module(assessment)


class CertificateAssessmentTests(unittest.TestCase):
    def fields(self, **overrides):
        now = datetime.now(timezone.utc)
        fields = {
            "namespace": "app",
            "resource": "secrets/web",
            "key": "tls.crt",
            "certificate_index": 1,
            "subject": "CN=web",
            "issuer": "CN=issuer",
            "serial": "01",
            "not_before": (now - timedelta(days=30)).strftime("%b %d %H:%M:%S %Y GMT"),
            "not_after": (now + timedelta(days=365)).strftime("%b %d %H:%M:%S %Y GMT"),
            "sha256_fingerprint": "AA:BB",
            "public_key_algorithm": "RSA",
            "public_key_details": "Public-Key: (2048 bit)",
            "signature_algorithm": "sha256WithRSAEncryption",
        }
        fields.update(overrides)
        return fields

    def test_rsa_2048_is_vulnerable_but_not_legacy(self):
        certificate = assessment.enrich_certificate(self.fields())
        self.assertEqual(certificate["quantum_assessment"]["classification"], "QUANTUM_VULNERABLE")
        self.assertEqual(certificate["legacy_assessment"]["classification"], "NOT_LEGACY")

    def test_weak_rsa_is_critical_and_vulnerable(self):
        certificate = assessment.enrich_certificate(self.fields(
            public_key_details="Public-Key: (1024 bit)",
        ))
        self.assertEqual(certificate["legacy_assessment"]["classification"], "LEGACY_CRITICAL")
        self.assertEqual(certificate["quantum_assessment"]["classification"], "QUANTUM_VULNERABLE")

    def test_sha1_and_expiry_are_legacy_but_quantum_is_certificate_level(self):
        certificate = assessment.enrich_certificate(self.fields(
            signature_algorithm="sha1WithRSAEncryption",
            not_after=(datetime.now(timezone.utc) - timedelta(days=1)).strftime("%b %d %H:%M:%S %Y GMT"),
        ))
        self.assertEqual(certificate["legacy_assessment"]["classification"], "LEGACY_HIGH")
        self.assertEqual(certificate["quantum_assessment"]["classification"], "QUANTUM_VULNERABLE")
        self.assertTrue(certificate["quantum_assessment"]["certificate_level"])
        self.assertFalse(certificate["quantum_assessment"]["protocol_level_assessed"])

    def test_ecdsa_unknown_pqc_subject_and_mlkem_not_signature(self):
        ecdsa = assessment.enrich_certificate(self.fields(
            public_key_algorithm="ECDSA",
            public_key_details="Public-Key: (256 bit)",
            public_key_curve="prime256v1",
        ))
        self.assertEqual(ecdsa["quantum_assessment"]["classification"], "QUANTUM_VULNERABLE")

        mlkem = assessment.enrich_certificate(self.fields(
            public_key_algorithm="ML-KEM-768",
            signature_algorithm="RSA",
        ))
        self.assertEqual(mlkem["quantum_assessment"]["classification"], "QUANTUM_UNKNOWN")
        self.assertTrue(mlkem["quantum_assessment"]["mlkem_treated_as_signature"] is False)

    def test_pqc_signature_requires_pqc_subject(self):
        safe = assessment.enrich_certificate(self.fields(
            public_key_algorithm="ML-DSA-65",
            signature_algorithm="ML-DSA-65",
        ))
        self.assertEqual(safe["quantum_assessment"]["classification"], "QUANTUM_SAFE")

        rsa_signed_pqc_subject = assessment.enrich_certificate(self.fields(
            public_key_algorithm="ML-DSA-65",
            signature_algorithm="RSA",
        ))
        self.assertEqual(rsa_signed_pqc_subject["quantum_assessment"]["classification"], "QUANTUM_UNKNOWN")

    def test_expiration_status_and_deduplication(self):
        fields = self.fields(
            not_after=(datetime.now(timezone.utc) + timedelta(days=5)).strftime("%b %d %H:%M:%S %Y GMT"),
        )
        certificate = assessment.enrich_certificate(fields)
        self.assertEqual(certificate["validity"]["expiration_status"], "EXPIRING_CRITICAL")

        duplicate = assessment.deduplicate_certificates([certificate, {**certificate, "key": "issuer.crt"}])
        self.assertEqual(len(duplicate), 1)

    def test_unknown_algorithm_is_not_invented(self):
        certificate = assessment.enrich_certificate(self.fields(
            public_key_algorithm="UNSUPPORTED-ALGORITHM",
            signature_algorithm="UNSUPPORTED-SIGNATURE",
        ))
        self.assertEqual(certificate["quantum_assessment"]["classification"], "QUANTUM_UNKNOWN")

    def test_conflicting_duplicates_retain_both_origins(self):
        first = assessment.enrich_certificate(self.fields(resource="configmaps/web"))
        second = assessment.enrich_certificate(self.fields(
            resource="secrets/web", public_key_details="Public-Key: (1024 bit)",
        ))
        result = assessment.deduplicate_certificates([first, second])[0]
        self.assertEqual(result["certificate_source"], second["certificate_source"])
        self.assertIn("public_key_details", result["conflicts"][0]["fields"])
        self.assertEqual(result["conflicts"][0]["sources"],
                         [first["certificate_source"], second["certificate_source"]])


if __name__ == "__main__":
    unittest.main()
