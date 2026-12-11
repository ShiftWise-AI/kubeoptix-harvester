import base64
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("collect_certificates", ROOT / "src/collect_certificates.py")
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)


def make_certificate(key, name):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode()


class CertificateCollectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rsa = make_certificate(rsa.generate_private_key(public_exponent=65537, key_size=2048), "rsa.test")
        cls.ec = make_certificate(ec.generate_private_key(ec.SECP256R1()), "ec.test")
        cls.private_marker = "-----BEGIN PRIVATE KEY-----\nNEVER_STORE_THIS\n-----END PRIVATE KEY-----"
        cls.resources = {
            "secrets": [{"metadata": {"name": "openshift-service-ca.crt"}, "data": {
                "tls.crt": base64.b64encode((cls.rsa + cls.ec).encode()).decode(),
                "tls.key": base64.b64encode(cls.private_marker.encode()).decode(),
                "password": base64.b64encode(b"never-save-credential").decode(),
            }}],
            "configmaps": [
                {"metadata": {"name": "openshift-service-ca.crt"}, "data": {"ca.crt": cls.rsa}},
                {"metadata": {"name": "kube-root-ca.crt"}, "data": {"ca.crt": cls.rsa}},
                {"metadata": {"name": "app-kube-root-ca.crt"}, "data": {"ca.crt": cls.ec}},
            ],
            "routes": [{"metadata": {"name": "web"}, "spec": {"tls": {
                "certificate": cls.rsa, "key": cls.private_marker,
            }}}],
        }

    def collect(self, missing=None):
        def get(kind, namespace):
            if kind == missing:
                raise ValueError("sensitive error should not be exposed")
            return self.resources[kind]
        with patch.object(collector, "get_resources", side_effect=get):
            return collector.collect("sample")

    def test_extracts_chain_and_excludes_only_platform_configmaps(self):
        evidence, limitations = self.collect()
        self.assertEqual(limitations, [])
        self.assertEqual(evidence["status"], "collected")
        certs = evidence["certificates"]
        self.assertEqual([(c["resource"], c["certificate_index"]) for c in certs], [
            ("secrets/openshift-service-ca.crt", 1), ("secrets/openshift-service-ca.crt", 2),
            ("configmaps/app-kube-root-ca.crt", 1), ("routes/web", 1),
        ])
        self.assertEqual(certs[0]["cryptographic_metadata"]["public_key_algorithm"], "RSA")
        self.assertEqual(certs[0]["cryptographic_metadata"]["public_key_size"], 2048)
        self.assertEqual(certs[1]["cryptographic_metadata"]["named_curve"], "secp256r1")
        self.assertEqual(certs[0]["extensions"]["subject_alternative_name"]["value"], ["DNS:rsa.test"])
        self.assertEqual(certs[0]["signature_algorithm_oid"], "1.2.840.113549.1.1.11")
        self.assertEqual(certs[0]["cryptographic_metadata"]["signature_hash_algorithm"], "SHA-256")
        self.assertEqual(certs[0]["chain_metadata"], {"is_self_signed": True, "chain_validation_status": "unknown"})
        self.assertTrue(certs[0]["not_before"].endswith("Z"))
        serialized = json.dumps(evidence)
        for sensitive in (self.private_marker, "NEVER_STORE_THIS", "never-save-credential", self.rsa):
            self.assertNotIn(sensitive, serialized)

    def test_post_quantum_public_key_algorithm_is_preserved_from_oid(self):
        for oid_value, algorithm in (
            ("2.16.840.1.101.3.4.3.18", "ML-DSA-65"),
            ("2.16.840.1.101.3.4.3.20", "SLH-DSA-SHA2-128s"),
        ):
            with self.subTest(algorithm=algorithm):
                oid = SimpleNamespace(_name="Unknown OID", dotted_string=oid_value)
                self.assertEqual(collector.public_key_algorithm(object(), oid), algorithm)

    def test_unsupported_public_key_type_still_collects_certificate_metadata(self):
        inner = x509.load_pem_x509_certificate(self.rsa.encode())

        class UnsupportedKeyCertificate:
            public_key_algorithm_oid = SimpleNamespace(
                _name="Unknown OID",
                dotted_string="2.16.840.1.101.3.4.3.20",
            )
            signature_algorithm_oid = SimpleNamespace(
                _name="Unknown OID",
                dotted_string="2.16.840.1.101.3.4.3.20",
            )

            def __getattr__(self, name):
                return getattr(inner, name)

            def public_key(self):
                raise UnsupportedAlgorithm("unsupported public key")

            def verify_directly_issued_by(self, issuer):
                raise UnsupportedAlgorithm("unsupported signature")

        record = collector.certificate_metadata(
            UnsupportedKeyCertificate(), "sample", "secrets/slh", "tls.crt", 1, "PEM",
        )

        self.assertEqual(
            record["cryptographic_metadata"]["public_key_algorithm"],
            "SLH-DSA-SHA2-128s",
        )
        self.assertEqual(
            record["cryptographic_metadata"]["signature_algorithm"],
            "SLH-DSA-SHA2-128s",
        )
        self.assertIsNone(record["cryptographic_metadata"]["public_key_size"])

    def test_empty_and_failed_collection(self):
        with patch.object(collector, "get_resources", return_value=[]):
            evidence, limitations = collector.collect("sample")
        self.assertEqual(evidence, {"status": "collected", "certificates": []})
        self.assertEqual(limitations, [])
        evidence, limitations = self.collect(missing="secrets")
        self.assertEqual(evidence, {"status": "not_collected", "certificates": []})
        self.assertIn("secrets", limitations[0])
        self.assertNotIn("sensitive error", str(limitations))

    def test_snapshot_uniqueness_and_invalid_snapshots(self):
        evidence, limitations = self.collect()
        with tempfile.TemporaryDirectory() as root:
            path = collector.write_snapshot("sample", Path(root), evidence, limitations)
            second = collector.write_snapshot("sample", Path(root), evidence, limitations)
            self.assertEqual(path.parent.parent.name, "quantum-metadata")
            self.assertEqual(path.name, "evidence.json")
            self.assertNotEqual(path, second)
            self.assertLess(collector.validate_snapshot(path, "sample"),
                            collector.validate_snapshot(second, "sample"))
            path.write_text("{", encoding="utf-8")
            with self.assertRaises(ValueError):
                collector.write_snapshot("sample", Path(root), evidence, limitations)

    def test_retained_snapshot_with_invalid_nested_values_blocks_publication(self):
        evidence, limitations = self.collect()
        with tempfile.TemporaryDirectory() as root:
            path = collector.write_snapshot("sample", Path(root), evidence, limitations)
            data = json.loads(path.read_text())
            data["certificate_evidence"]["certificates"][0]["subject"] = []
            path.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                collector.write_snapshot("sample", Path(root), evidence, limitations)

    def test_der_certificate_and_malformed_chain(self):
        cert = x509.load_pem_x509_certificate(self.rsa.encode())
        der = cert.public_bytes(serialization.Encoding.DER)
        secret = {"metadata": {"name": "der"}, "data": {
            "certificate": base64.b64encode(der).decode(),
        }}
        with patch.object(collector, "get_resources", side_effect=lambda kind, ns: [secret] if kind == "secrets" else []):
            evidence, _ = collector.collect("sample")
        self.assertEqual(evidence["certificates"][0]["certificate_format"], "DER")
        secret["data"]["certificate"] = base64.b64encode(b"-----BEGIN CERTIFICATE-----bad").decode()
        with patch.object(collector, "get_resources", side_effect=lambda kind, ns: [secret] if kind == "secrets" else []):
            evidence, limitations = collector.collect("sample")
        self.assertEqual(evidence["status"], "not_collected")
        self.assertTrue(limitations)

    def test_cli_writes_evidence_without_sensitive_contents_or_logs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            fixtures = root / "fixtures"
            fixtures.mkdir()
            for kind, items in self.resources.items():
                (fixtures / f"{kind}.json").write_text(json.dumps({"items": items}))
            oc = root / "oc"
            oc.write_text(
                "#!/bin/sh\n"
                "case \"$2\" in\n"
                "secrets|configmaps) cat \"$FIXTURES/$2.json\" ;;\n"
                "routes.route.openshift.io) cat \"$FIXTURES/routes.json\" ;;\n"
                "*) exit 1 ;;\n"
                "esac\n"
            )
            oc.chmod(0o700)
            metadata = root / "metadata"
            workload = metadata / "sample/apps/web/deployments/web.yaml"
            workload.parent.mkdir(parents=True)
            workload.write_text("kind: Deployment\n")
            env = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}",
                       FIXTURES=str(fixtures), KUBEOPTIX_METADATA_DIR=str(metadata))
            result = subprocess.run(
                [sys.executable, str(ROOT / "src/collect_certificates.py"), "sample"],
                env=env, text=True, capture_output=True, check=True,
            )
            paths = list(metadata.glob("sample/resources/quantum-metadata/run-*/evidence.json"))
            self.assertEqual(len(paths), 1)
            self.assertEqual(workload.read_text(), "kind: Deployment\n")
            content = paths[0].read_text() + result.stdout + result.stderr
            for sensitive in (self.private_marker, "NEVER_STORE_THIS", "never-save-credential", self.rsa):
                self.assertNotIn(sensitive, content)

    def test_cli_read_failure_reports_not_collected_without_exposing_stderr(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            oc = root / "oc"
            oc.write_text(
                "#!/bin/sh\n"
                "if [ \"$2\" = secrets ]; then echo never-save-credential >&2; exit 1; fi\n"
                "echo '{\"items\": []}'\n"
            )
            oc.chmod(0o700)
            env = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}",
                       KUBEOPTIX_METADATA_DIR=str(root / "metadata"))
            result = subprocess.run(
                [sys.executable, str(ROOT / "src/collect_certificates.py"), "sample"],
                env=env, text=True, capture_output=True,
            )
            self.assertNotEqual(result.returncode, 0)
            path = next((root / "metadata").glob("sample/resources/quantum-metadata/run-*/evidence.json"))
            payload = json.loads(path.read_text())
            self.assertEqual(payload["certificate_evidence"], {"status": "not_collected", "certificates": []})
            self.assertTrue(payload["limitations"])
            self.assertNotIn("never-save-credential", path.read_text() + result.stdout + result.stderr)

    def test_equal_latest_timestamps_block_new_snapshot(self):
        evidence, limitations = self.collect()
        with tempfile.TemporaryDirectory() as root:
            first = collector.write_snapshot("sample", Path(root), evidence, limitations)
            second = collector.write_snapshot("sample", Path(root), evidence, limitations)
            second.write_text(first.read_text())
            with self.assertRaises(ValueError):
                collector.write_snapshot("sample", Path(root), evidence, limitations)

    def test_route_manifest_removes_private_key(self):
        route = {"kind": "Route", "metadata": {"name": "web"}, "spec": {
            "host": "web.test", "tls": {"termination": "edge", "key": self.private_marker},
        }}
        result = subprocess.run(
            [sys.executable, str(ROOT / "src/sanitize_manifest.py")],
            input=json.dumps(route), text=True, capture_output=True, check=True,
        )
        self.assertNotIn(self.private_marker, result.stdout + result.stderr)
        sanitized = json.loads(result.stdout)
        self.assertEqual(sanitized["spec"]["host"], "web.test")
        self.assertEqual(sanitized["spec"]["tls"], {"termination": "edge"})

    def test_workload_projection_preserves_references_without_credentials(self):
        workload = {
            "apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": "web", "namespace": "sample", "annotations": {"password": "do-not-store"}},
            "spec": {"replicas": 2, "template": {"spec": {
                "volumes": [{"name": "cert", "secret": {"secretName": "web-tls"}}],
                "containers": [{
                    "name": "web", "image": "example/web:v1", "args": ["do-not-store"],
                    "env": [
                        {"name": "PASSWORD", "value": "do-not-store"},
                        {"name": "CERT", "valueFrom": {"secretKeyRef": {"name": "web-tls", "key": "tls.crt"}}},
                    ],
                    "resources": {"requests": {"cpu": "100m", "memory": "128Mi"}},
                }],
            }}},
        }
        result = subprocess.run(
            [sys.executable, str(ROOT / "src/sanitize_manifest.py")],
            input=json.dumps(workload), text=True, capture_output=True, check=True,
        )
        self.assertNotIn("do-not-store", result.stdout + result.stderr)
        document = json.loads(result.stdout)
        container = document["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(container["env"][1]["valueFrom"]["secretKeyRef"]["name"], "web-tls")
        self.assertEqual(container["resources"]["requests"]["cpu"], "100m")
        self.assertEqual(document["spec"]["template"]["spec"]["volumes"][0]["secret"]["secretName"], "web-tls")
        core = ROOT.parent / "kubeoptix-core-ai" / "src"
        if core.exists():
            with tempfile.TemporaryDirectory() as root:
                path = Path(root) / "web.yaml"
                path.write_text(result.stdout)
                code = """
import sys
from pathlib import Path
from kubeoptix_core_ai.parsers.workload_controller import parse_workload_controller
workload = parse_workload_controller(Path(sys.argv[1]))
assert workload.replicas_desired == 2
assert 'web-tls' in workload.referenced_secrets
assert workload.containers[0].cpu_request is not None
"""
                subprocess.run([sys.executable, "-c", code, str(path)],
                               env=dict(os.environ, PYTHONPATH=str(core)), check=True)

    def test_configmap_and_unknown_resource_never_copy_data(self):
        for kind in ("ConfigMap", "CustomResource"):
            document = {"kind": kind, "metadata": {"name": "sample", "annotations": {"token": "private"}},
                        "data": {"password": "private"}, "spec": {"password": "private"}}
            result = subprocess.run(
                [sys.executable, str(ROOT / "src/sanitize_manifest.py")],
                input=json.dumps(document), text=True, capture_output=True, check=True,
            )
            self.assertNotIn("private", result.stdout + result.stderr)
            if kind == "ConfigMap":
                self.assertEqual(json.loads(result.stdout)["data"], {"password": None})

    def test_worker_collector_writes_only_allowed_fields(self):
        node = {
            "apiVersion": "v1", "kind": "Node",
            "metadata": {"name": "worker", "annotations": {"token": "never-save-credential"}},
            "status": {"capacity": {"cpu": "4", "memory": "8Gi"},
                       "conditions": [{"type": "Ready", "status": "True", "message": "never-save-credential"}]},
        }
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "node.json").write_text(json.dumps(node))
            oc = root / "oc"
            oc.write_text(
                "#!/bin/sh\n"
                "if [ \"$1\" = whoami ]; then exit 0; fi\n"
                "if [ \"$2\" = nodes ]; then echo worker; exit 0; fi\n"
                "cat \"$NODE_FIXTURE\"\n"
            )
            oc.chmod(0o700)
            output = root / "output"
            result = subprocess.run(
                ["bash", str(ROOT / "collectors/oc_collect_worknodes.sh"), "-o", str(output)],
                env=dict(os.environ, PATH=f"{root}:{os.environ['PATH']}", NODE_FIXTURE=str(root / "node.json")),
                text=True, capture_output=True, check=True,
            )
            content = (output / "worknodes/worker.yaml").read_text()
            self.assertNotIn("never-save-credential", content + result.stdout + result.stderr)
            self.assertEqual(json.loads(content)["status"]["capacity"]["cpu"], "4")

    def test_core_analyzer_reads_and_selects_latest_snapshot(self):
        core = ROOT.parent / "kubeoptix-core-ai" / "src"
        if not core.exists():
            self.skipTest("Core AI source unavailable")
        evidence, limitations = self.collect()
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            collector.write_snapshot("sample", root, {"status": "not_collected", "certificates": []}, ["unavailable"])
            latest = collector.write_snapshot("sample", root, evidence, limitations)
            code = """
import sys
from pathlib import Path
from kubeoptix_core_ai.config import AnalyzerConfig
from kubeoptix_core_ai.loaders.workload_loader import WorkloadLoader
root, latest = map(Path, sys.argv[1:])
nodes = root / 'nodes'
nodes.mkdir()
bundle = WorkloadLoader(AnalyzerConfig(workloads_base=root, worknodes_path=nodes)).load_namespace('sample')
assert bundle.quantum_evidence.source_path == str(latest)
assert len(bundle.certificates) == 4
assert bundle.certificates[0].key_size == 2048
assert bundle.certificates[0].sans == ('DNS:rsa.test',)
assert bundle.certificates[0].not_before is not None
assert bundle.certificates[1].curve == 'secp256r1'
assert bundle.certificates[0].signature_algorithm
"""
            env = dict(os.environ, PYTHONPATH=str(core))
            subprocess.run([sys.executable, "-c", code, str(root), str(latest)], env=env, check=True)
            newest = collector.write_snapshot(
                "sample", root, {"status": "not_collected", "certificates": []}, ["unavailable"]
            )
            code = """
import sys
from pathlib import Path
from kubeoptix_core_ai.config import AnalyzerConfig
from kubeoptix_core_ai.loaders.workload_loader import WorkloadLoader
root, latest = map(Path, sys.argv[1:])
bundle = WorkloadLoader(AnalyzerConfig(workloads_base=root, worknodes_path=root / 'nodes')).load_namespace('sample')
assert bundle.quantum_evidence.source_path == str(latest)
assert bundle.quantum_evidence.certificate_status == 'not_collected'
assert not bundle.certificates
"""
            subprocess.run([sys.executable, "-c", code, str(root), str(newest)], env=env, check=True)


if __name__ == "__main__":
    unittest.main()
