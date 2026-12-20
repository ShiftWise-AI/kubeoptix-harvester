import importlib.util
import io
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
from contextlib import redirect_stderr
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

    @patch.object(metadata.subprocess, "run")
    def test_denied_read_does_not_expose_server_message(self, run):
        run.side_effect = subprocess.CalledProcessError(
            1, ["oc"], stderr="Forbidden: secret-token"
        )
        with self.assertRaisesRegex(ValueError, "Forbidden") as error:
            metadata.oc_items("pods", "app")
        self.assertNotIn("secret-token", str(error.exception))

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
        with patch.dict(os.environ, {"HARVESTER_TLS_ALLOW_UNVERIFIED": "false"}):
            report, failed = metadata.collect("app", {}, True)
        self.assertTrue(failed)
        self.assertEqual(report["tls_probe_summary"], {
            "status": "incomplete", "eligible": 1, "attempted": 1,
            "verified": 0, "unverified": 0, "failed": 1,
        })
        self.assertEqual(report["routes"][0]["tls_observation"]["status"], "handshake_or_verification_failed")
        self.assertEqual(report["routes"][0]["tls_observation"]["verification_error"], "certificate expired")
        self.assertEqual(report["routes"][0]["tls_observation"]["failure_reason"], "certificate expired")
        self.assertIsNone(report["routes"][1]["tls_observation"])
        self.assertEqual(report["tls_client"], "OpenSSL test")
        self.assertEqual(run.call_count, 2)

    @patch.object(metadata.subprocess, "run")
    @patch.object(metadata, "oc_items")
    def test_unverified_fallback_collects_handshake_and_keeps_verification_error(self, get, run):
        get.side_effect = self.items
        run.side_effect = [
            subprocess.CompletedProcess([], 1, "", "verify error:num=18:self-signed certificate\n"),
            subprocess.CompletedProcess([], 0, "", "Protocol version: TLSv1.3\n"
                                        "Ciphersuite: TLS_AES_256_GCM_SHA384\n"),
            subprocess.CompletedProcess([], 0, "OpenSSL test\n", ""),
        ]
        with patch.dict(os.environ, {"HARVESTER_TLS_ALLOW_UNVERIFIED": "true"}):
            report, failed = metadata.collect("app", {}, True)

        self.assertFalse(failed)
        self.assertEqual(report["tls_probe_summary"], {
            "status": "completed", "eligible": 1, "attempted": 1,
            "verified": 0, "unverified": 1, "failed": 0,
        })
        observation = report["routes"][0]["tls_observation"]
        self.assertEqual(observation["status"], "unverified")
        self.assertEqual(observation["verification_error"], "self-signed certificate")
        self.assertEqual(observation["failure_reason"], "self-signed certificate")
        self.assertEqual(observation["protocol"], "TLSv1.3")
        self.assertEqual(observation["cipher"], "TLS_AES_256_GCM_SHA384")
        self.assertEqual(report["tls_probe_summary"]["verified"], 0)
        self.assertEqual(observation["unverified_observation"]["status"], "unverified")

    @patch.object(metadata.subprocess, "run")
    @patch.object(metadata, "oc_items")
    def test_failed_handshake_retains_weak_certificate_metadata(self, get, run):
        get.side_effect = self.items
        run.side_effect = [
            subprocess.CompletedProcess([], 1, "", "verify error:num=66:EE certificate key too weak\n"),
            subprocess.CompletedProcess([], 0, "OpenSSL test\n", ""),
        ]
        certificate = metadata.enrich_certificate({
            "namespace": "app", "resource": "secrets/web", "key": "tls.crt",
            "certificate_index": 1, "public_key_algorithm": "RSA",
            "public_key_details": "Public-Key: (1024 bit)",
            "signature_algorithm": "sha256WithRSAEncryption",
        })
        certificates = {"status": "collected", "certificates": [certificate]}
        with patch.dict(os.environ, {"HARVESTER_TLS_ALLOW_UNVERIFIED": "false"}):
            report, failed = metadata.collect("app", {}, True, certificates=certificates)

        self.assertTrue(failed)
        self.assertEqual(report["routes"][0]["tls_observation"]["verification_error"],
                         "EE certificate key too weak")
        observed = report["certificate_evidence"]["certificates"][0]
        self.assertEqual(observed["cryptographic_metadata"]["public_key_size"], 1024)
        self.assertEqual(observed["legacy_assessment"]["classification"], "LEGACY_CRITICAL")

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

    @patch.object(metadata.subprocess, "run")
    def test_connection_failure_is_recorded(self, run):
        run.return_value = subprocess.CompletedProcess(
            [], 1, "", "connect: Connection refused\n",
        )

        observation = metadata.probe_tls("web.example.test")

        self.assertEqual(observation["status"], "handshake_or_verification_failed")
        self.assertEqual(observation["failure_reason"], "connect: Connection refused")

    @patch.object(metadata.subprocess, "run")
    def test_tls_verification_error_reports_the_actual_cause(self, run):
        run.return_value = subprocess.CompletedProcess(
            [], 1, "", "verify error:num=66:EE certificate key too weak\n"
            "error:0A000086:SSL routines:certificate verify failed\n",
        )
        observation = metadata.probe_tls("web.example.test")
        self.assertEqual(observation["verification_error"], "EE certificate key too weak")
        self.assertEqual(observation["failure_reason"], "EE certificate key too weak")

    @patch.object(metadata.subprocess, "run")
    def test_unverified_fallback_preserves_verification_failure(self, run):
        run.side_effect = [
            subprocess.CompletedProcess([], 1, "", "verify error:num=18:self-signed certificate\n"),
            subprocess.CompletedProcess([], 0, "", "Protocol version: TLSv1.3\n"
                                        "Ciphersuite: TLS_AES_256_GCM_SHA384\n"),
        ]
        with patch.dict(os.environ, {"HARVESTER_TLS_ALLOW_UNVERIFIED": "true"}):
            observation = metadata.probe_tls("web.example.test")

        self.assertEqual(observation["status"], "unverified")
        self.assertEqual(observation["verification_error"], "self-signed certificate")
        self.assertEqual(observation["protocol"], "TLSv1.3")
        self.assertEqual(observation["cipher"], "TLS_AES_256_GCM_SHA384")
        fallback = observation["unverified_observation"]
        self.assertEqual(fallback["status"], "unverified")
        self.assertEqual(fallback["protocol"], "TLSv1.3")
        self.assertEqual(fallback["cipher"], "TLS_AES_256_GCM_SHA384")
        self.assertIn("-verify_return_error", run.call_args_list[0].args[0])
        self.assertNotIn("-verify_return_error", run.call_args_list[1].args[0])

    @patch.object(metadata.subprocess, "run")
    def test_unverified_fallback_is_not_used_for_connection_failure(self, run):
        run.return_value = subprocess.CompletedProcess([], 1, "", "connect: Connection refused\n")
        with patch.dict(os.environ, {"HARVESTER_TLS_ALLOW_UNVERIFIED": "true"}):
            observation = metadata.probe_tls("web.example.test")
        self.assertNotIn("unverified_observation", observation)
        self.assertEqual(run.call_count, 1)

    def test_invalid_unverified_setting_fails_explicitly(self):
        with patch.dict(os.environ, {"HARVESTER_TLS_ALLOW_UNVERIFIED": "yes"}):
            with self.assertRaisesRegex(ValueError, "must be true or false"):
                metadata.probe_tls("web.example.test")

    def test_configured_tls_ca_must_exist(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {"HARVESTER_TLS_CA_FILE": str(Path(directory) / "missing")}):
                with self.assertRaisesRegex(ValueError, "TLS CA bundle"):
                    metadata.probe_tls("web.example.test")
                with patch.object(sys, "argv", ["quantum_metadata.py", "-n", "app"]), \
                        patch.object(metadata, "collect") as collect, redirect_stderr(io.StringIO()):
                    self.assertEqual(metadata.main(), 1)
                    collect.assert_not_called()

    @patch.object(metadata.subprocess, "run")
    def test_timeout_is_incomplete_evidence(self, run):
        run.side_effect = subprocess.TimeoutExpired("openssl", 10)
        observation = metadata.probe_tls("web.example.test")
        self.assertEqual(observation["status"], "timeout")
        self.assertEqual(observation["failure_reason"], "TLS probe timed out")
        self.assertIsNone(observation["protocol"])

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
                    with patch.dict(os.environ, {"HARVESTER_TLS_CA_FILE": str(certificate)}):
                        observation = metadata.probe_tls("localhost", listener.getsockname()[1])
                finally:
                    server.join(timeout=12)
                self.assertFalse(server.is_alive())
                self.assertEqual(observation["status"], "verified")
                self.assertIn(observation["protocol"], ("TLSv1.2", "TLSv1.3"))
                self.assertTrue(observation["cipher"])
                self.assertTrue(observation["key_exchange"])

    def test_real_weak_self_signed_tls_unverified_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            certificate = Path(directory) / "cert.pem"
            key = Path(directory) / "key.pem"
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:1024", "-nodes", "-days", "1",
                 "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                 "-keyout", str(key), "-out", str(certificate)],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.set_ciphers("DEFAULT:@SECLEVEL=0")
            context.load_cert_chain(certificate, key)
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(2)
                listener.settimeout(10)

                def serve():
                    for _ in range(2):
                        connection, _ = listener.accept()
                        try:
                            with connection, context.wrap_socket(connection, server_side=True):
                                pass
                        except ssl.SSLError:
                            pass

                server = threading.Thread(target=serve)
                server.start()
                try:
                    with patch.dict(os.environ, {"HARVESTER_TLS_ALLOW_UNVERIFIED": "true"}, clear=True):
                        observation = metadata.probe_tls("localhost", listener.getsockname()[1])
                finally:
                    server.join(timeout=12)
                self.assertFalse(server.is_alive())
                self.assertEqual(observation["status"], "unverified")
                self.assertIn("key too weak", observation["verification_error"])
                self.assertEqual(observation["unverified_observation"]["status"], "unverified")
                self.assertIn("key too weak", observation["unverified_observation"]["verification_error"])
                self.assertTrue(observation["unverified_observation"]["protocol"])
                self.assertTrue(observation["unverified_observation"]["cipher"])

    def test_configured_ca_preserves_default_trust_store(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("server", "other"):
                subprocess.run(
                    ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                     "-subj", f"/CN={name}", "-addext", "subjectAltName=DNS:localhost",
                     "-keyout", str(root / f"{name}.key"), "-out", str(root / f"{name}.pem")],
                    check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(root / "server.pem", root / "server.key")
            ca_dir = root / "trusted-directory"
            ca_dir.mkdir()
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(3)
                listener.settimeout(10)

                def serve():
                    for _ in range(3):
                        connection, _ = listener.accept()
                        try:
                            with connection, context.wrap_socket(connection, server_side=True):
                                pass
                        except ssl.SSLError:
                            pass

                server = threading.Thread(target=serve)
                server.start()
                try:
                    with patch.dict(os.environ, {
                        "HARVESTER_TLS_CA_FILE": str(root / "other.pem"),
                        "SSL_CERT_DIR": str(ca_dir),
                    }):
                        untrusted = metadata.probe_tls("localhost", listener.getsockname()[1])
                        certificate_hash = subprocess.check_output(
                            ["openssl", "x509", "-hash", "-noout", "-in", str(root / "server.pem")],
                            text=True,
                        ).strip()
                        ca_entry = ca_dir / f"{certificate_hash}.0"
                        ca_entry.symlink_to(root / "server.pem")
                        trusted_directory = metadata.probe_tls("localhost", listener.getsockname()[1])
                        ca_entry.unlink()
                        with patch.dict(os.environ, {"SSL_CERT_FILE": str(root / "server.pem")}):
                            trusted_file = metadata.probe_tls("localhost", listener.getsockname()[1])
                finally:
                    server.join(timeout=12)
                self.assertFalse(server.is_alive())
                self.assertEqual(untrusted["status"], "handshake_or_verification_failed")
                self.assertIsNotNone(untrusted["verification_error"])
                self.assertEqual(trusted_directory["status"], "verified")
                self.assertEqual(trusted_file["status"], "verified")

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

    def test_external_evidence_validation_and_coverage(self):
        record = {
            "category": "pki", "subject": "issuer", "status": "passed",
            "source": "operator", "observed_at": "2026-01-02T03:04:05Z",
            "details": {"operation": "revocation", "result": "success"},
            "references": ["internal-report-1"],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence.json"
            path.write_text(json.dumps({"namespace": "app", "evidence": [record]}), encoding="utf-8")
            evidence = metadata.load_evidence(path, "app")
            with patch.object(metadata, "oc_items", side_effect=self.items):
                report, _ = metadata.collect("app", {}, False, evidence)
            self.assertEqual(report["declared_evidence"], [record])
            self.assertEqual(report["declared_evidence_coverage"]["pki"], "provided")
            self.assertEqual(report["declared_evidence_coverage"]["tls_interoperability"], "not_provided")
            with self.assertRaisesRegex(ValueError, "namespace"):
                metadata.load_evidence(path, "other")
            record["observed_at"] = "2026-01-02T03:04:05"
            path.write_text(json.dumps({"namespace": "app", "evidence": [record]}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "timezone"):
                metadata.load_evidence(path, "app")

    @patch.object(metadata, "oc_items")
    def test_readiness_summary_uses_reported_validation_and_never_infers_hndl_from_certificates(self, get):
        get.side_effect = self.items
        self.routes[0]["metadata"]["annotations"] = {}
        certificates = {"status": "collected", "certificates": [{"subject": "CN=web"}]}

        report, _ = metadata.collect("app", {}, False, certificates=certificates)
        summary = report["readiness_summary"]
        self.assertEqual(report["schema_version"], 4)
        self.assertEqual(summary["status"], "insufficient_metadata")
        self.assertEqual(summary["required_validation_coverage_percent"], 0.0)
        self.assertEqual(summary["required_validations"], ["clients", "servers", "tls_libraries", "pki"])
        self.assertEqual(summary["unreported_or_unpassed"], summary["required_validations"])
        self.assertFalse(summary["evidence_independently_verified"])
        self.assertFalse(summary["readiness_assessed"])
        self.assertEqual(summary["hndl"]["status"], "not_assessed")
        self.assertFalse(summary["hndl"]["sensitivity_inferred_from_certificate_metadata"])

        documented = [{
            "category": category, "subject": category, "status": "documented",
            "source": "operator", "observed_at": "2026-01-02T03:04:05Z",
            "details": {"result": "documented"}, "references": [],
        } for category in ("clients", "servers", "tls_libraries", "pki")]
        report, _ = metadata.collect("app", {}, False, documented, certificates)
        self.assertEqual(report["readiness_summary"]["required_validation_coverage_percent"], 0.0)
        self.assertEqual(report["readiness_summary"]["status"], "insufficient_metadata")

        evidence = [
            {"category": category, "subject": category, "status": "passed",
             "source": "operator", "observed_at": "2026-01-02T03:04:05Z",
             "details": {"result": "passed"}, "references": []}
            for category in ("clients", "servers", "tls_libraries", "pki")
        ]
        evidence.append({
            "category": "hndl", "subject": "application data", "status": "documented",
            "source": "operator", "observed_at": "2026-01-02T03:04:05Z",
            "details": {"confidentiality_years": 10}, "references": [],
        })
        report, _ = metadata.collect("app", {}, False, evidence, certificates)
        summary = report["readiness_summary"]
        self.assertEqual(summary["status"], "operator_reported_validations_complete")
        self.assertEqual(summary["required_validation_coverage_percent"], 100.0)
        self.assertEqual(summary["operator_reported_passes"], ["clients", "servers", "tls_libraries", "pki"])
        self.assertFalse(summary["readiness_assessed"])
        self.assertEqual(summary["hndl"]["status"], "operator_evidence_provided")
        self.assertFalse(summary["hndl"]["sensitivity_inferred_from_certificate_metadata"])

    def test_certificate_evidence_rejects_wrong_namespace(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "secrets" / "web"
            path.mkdir(parents=True)
            (path / "cert-1.txt").write_text(
                "namespace=other\nresource=secrets/web\nkey=cert\ncertificate_index=1\n"
                "subject=CN=test\nissuer=CN=test\nserial=01\nnotBefore=date\nnotAfter=date\n"
                "sha256 Fingerprint=AA\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "namespace does not match"):
                metadata.certificate_evidence(directory, "app")

    @patch.object(metadata, "oc_items")
    def test_empty_namespace_does_not_claim_successful_tls_testing(self, get):
        get.return_value = []
        with patch.object(metadata.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, "OpenSSL test\n", "")
            report, failed = metadata.collect("app", {}, True)
        self.assertFalse(failed)
        self.assertEqual(report["tls_probe_summary"]["status"], "no_tls_routes")
        self.assertEqual(report["tls_probe_summary"]["attempted"], 0)

    @patch.object(metadata, "collect")
    def test_cli_writes_report_and_warns_after_probe_error(self, collect):
        collect.return_value = (
            {
                "routes": [{"tls_observation": {"status": "timeout"}}],
                "tls_probe_summary": {"status": "incomplete"},
            },
            True,
        )
        with tempfile.TemporaryDirectory() as directory:
            previous_umask = os.umask(0o077)
            warnings = io.StringIO()
            try:
                with redirect_stderr(warnings), patch.object(
                    sys, "argv", ["quantum_metadata.py", "-n", "app", "-o", directory, "--probe-routes"]
                ):
                    self.assertEqual(metadata.main(), 2)
            finally:
                os.umask(previous_umask)
            self.assertIn("WARNING", warnings.getvalue())
            self.assertIn("incomplete", warnings.getvalue())
            output, = Path(directory).glob("app/resources/quantum-metadata/run-*/evidence.json")
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(output.read_text())["routes"][0]["tls_observation"]["status"], "timeout")
            collect.assert_called_once_with(
                "app", {}, True, [], {"status": "not_collected", "certificates": []},
            )

    @patch.object(metadata, "collect", side_effect=ValueError("could not read pods"))
    def test_cli_still_fails_if_collection_fails(self, collect):
        with tempfile.TemporaryDirectory() as directory, redirect_stderr(io.StringIO()):
            with patch.object(sys, "argv", ["quantum_metadata.py", "-n", "app", "-o", directory]):
                self.assertEqual(metadata.main(), 1)
            self.assertFalse(list(Path(directory).rglob("evidence.json")))

    @patch.object(metadata, "collect")
    def test_cli_probes_by_default_and_can_disable(self, collect):
        collect.return_value = ({"routes": []}, False)
        with tempfile.TemporaryDirectory() as directory:
            previous_umask = os.umask(0o077)
            try:
                for flags in ([], ["--no-probe-routes"]):
                    with patch.object(sys, "argv", ["quantum_metadata.py", "-n", "app", "-o", directory] + flags):
                        self.assertEqual(metadata.main(), 0)
            finally:
                os.umask(previous_umask)
        self.assertTrue(collect.call_args_list[0].args[2])
        self.assertFalse(collect.call_args_list[1].args[2])


if __name__ == "__main__":
    unittest.main()
