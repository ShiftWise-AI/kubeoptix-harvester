import importlib.util
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("quantum_metadata", ROOT / "src/quantum_metadata.py")
metadata = importlib.util.module_from_spec(spec)
spec.loader.exec_module(metadata)


class QuantumMetadataTests(unittest.TestCase):
    def setUp(self):
        self.routes = [{
            "metadata": {"name": "web", "annotations": {
                "harvester.kubeoptix.io/data-classification": "confidential",
                "harvester.kubeoptix.io/confidentiality-years": "10",
            }},
            "spec": {"host": "web.example.test", "tls": {"termination": "edge"}},
        }, {"metadata": {"name": "plain"}, "spec": {"host": "plain.example.test"}}]
        self.pods = [{
            "metadata": {"name": "web-pod"},
            "spec": {"containers": [{"name": "app", "image": "example/app:v1"}]},
            "status": {"containerStatuses": [{"name": "app", "imageID": "sha256:123"}]},
        }]

    def items(self, kind, namespace):
        self.assertEqual(namespace, "app")
        return self.routes if kind == "routes.route.openshift.io" else self.pods

    @patch.object(metadata, "probe_tls")
    @patch.object(metadata, "oc_items")
    def test_passive_evidence_preserves_both_declarations_and_never_probes(self, get, probe):
        get.side_effect = self.items
        declarations = {("route", "web"): {
            "data_classification": "internal", "confidentiality_years": 5,
        }}
        report, failed = metadata.collect("app", declarations, False)
        self.assertFalse(failed)
        probe.assert_not_called()
        route = report["routes"][0]
        self.assertIsNone(route["tls_observation"])
        self.assertEqual(route["hndl_declarations"]["annotations"]["confidentiality_years"], 10)
        self.assertEqual(route["hndl_declarations"]["operator_file"]["data_classification"], "internal")
        self.assertIsNone(report["pods"][0]["hndl_declarations"]["operator_file"])
        self.assertEqual(report["pods"][0]["containers"][0]["image_id"], "sha256:123")
        self.assertIsNone(report["tls_client"])

    @patch.object(metadata.subprocess, "run")
    @patch.object(metadata, "oc_items")
    def test_probe_only_tls_routes_and_reports_failed_verification(self, get, run):
        get.side_effect = self.items
        run.side_effect = [
            subprocess.CompletedProcess([], 1, "", "Verification error: certificate expired\n"),
            subprocess.CompletedProcess([], 0, "OpenSSL test\n", ""),
        ]
        report, failed = metadata.collect("app", {}, True)
        self.assertTrue(failed)
        self.assertEqual(report["routes"][0]["tls_observation"]["status"], "handshake_or_verification_failed")
        self.assertEqual(report["routes"][0]["tls_observation"]["verification_error"], "certificate expired")
        self.assertIsNone(report["routes"][1]["tls_observation"])
        self.assertEqual(report["tls_client"], "OpenSSL test")
        self.assertEqual(run.call_count, 2)

    @patch.object(metadata.subprocess, "run")
    def test_successful_handshake_and_invalid_host(self, run):
        run.return_value = subprocess.CompletedProcess(
            [], 0, "", "Protocol version: TLSv1.3\nCiphersuite: TLS_AES_256_GCM_SHA384\n"
            "Peer Temp Key: X25519, 253 bits\n"
        )
        observation = metadata.probe_tls("web.example.test")
        self.assertEqual(observation["status"], "verified")
        self.assertEqual(observation["protocol"], "TLSv1.3")
        self.assertEqual(observation["key_exchange"], "X25519, 253 bits")
        self.assertEqual(metadata.probe_tls("-invalid")["status"], "invalid_host")
        self.assertEqual(run.call_count, 1)

    def test_real_verified_tls_handshake(self):
        with tempfile.TemporaryDirectory() as directory:
            certificate = Path(directory) / "cert.pem"
            key = Path(directory) / "key.pem"
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                 "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                 "-keyout", str(key), "-out", str(certificate)],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certificate, key)
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                listener.settimeout(10)

                def serve():
                    connection, _ = listener.accept()
                    with connection, context.wrap_socket(connection, server_side=True) as tls:
                        tls.recv(1)

                server = threading.Thread(target=serve)
                server.start()
                try:
                    with patch.dict(os.environ, {"SSL_CERT_FILE": str(certificate)}):
                        observation = metadata.probe_tls("localhost", listener.getsockname()[1])
                finally:
                    server.join(timeout=12)
                self.assertFalse(server.is_alive())
                self.assertEqual(observation["status"], "verified")
                self.assertIn(observation["protocol"], ("TLSv1.2", "TLSv1.3"))
                self.assertTrue(observation["cipher"])
                self.assertTrue(observation["key_exchange"])

    @patch.object(metadata, "oc_items")
    def test_unknown_declaration_or_bad_annotation_fails(self, get):
        get.side_effect = self.items
        with self.assertRaisesRegex(ValueError, "not found"):
            metadata.collect("app", {("route", "missing"): {}}, False)
        self.routes[0]["metadata"]["annotations"]["harvester.kubeoptix.io/confidentiality-years"] = "-1"
        with self.assertRaisesRegex(ValueError, "invalid confidentiality-years"):
            metadata.collect("app", {}, False)

    def test_file_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "declarations.json"
            path.write_text(json.dumps({"resources": [
                {"kind": "pod", "name": "web-pod", "confidentiality_years": 20},
            ]}), encoding="utf-8")
            self.assertEqual(metadata.load_declarations(path)[("pod", "web-pod")]["confidentiality_years"], 20)
            path.write_text('{"resources":[{"kind":"pod","name":"x","confidentiality_years":true}]}', encoding="utf-8")
            with self.assertRaises(ValueError):
                metadata.load_declarations(path)

    @patch.object(metadata, "collect")
    def test_cli_writes_private_report_and_fails_for_probe_error(self, collect):
        collect.return_value = ({"routes": [{"tls_observation": {"status": "timeout"}}]}, True)
        with tempfile.TemporaryDirectory() as directory:
            previous_umask = os.umask(0o077)
            try:
                with patch.object(sys, "argv", ["quantum_metadata.py", "-n", "app", "-o", directory,
                                               "--probe-routes"]):
                    self.assertEqual(metadata.main(), 1)
            finally:
                os.umask(previous_umask)
            output, = Path(directory).glob("app/resources/quantum-metadata/run-*/evidence.json")
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(output.read_text())["routes"][0]["tls_observation"]["status"], "timeout")
            collect.assert_called_once_with("app", {}, True)


if __name__ == "__main__":
    unittest.main()
