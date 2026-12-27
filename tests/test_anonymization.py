import sys
import unittest
from unittest import mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import anonymization


class AnonymizationTest(unittest.TestCase):
    def test_provider_key_patterns_are_redacted(self):
        fixtures = [
            "openai_api_key=sk-openai1234567890abcdefghijklmnop",
            "anthropic-key: sk-ant-anthropic1234567890abcdefghij",
            "google_api_key=AIza1234567890abcdefghijklmnop",
            "github_token=ghp_1234567890abcdefghijklmnop",
            "gitlab_token=glpat-1234567890abcdefghijklmnop",
            "slack_token=xoxb-1234567890-abcdefghij",
            "stripe_key=sk-not-a-real-key-1234567890abcdefghijklmnop",
            "aws_access_key=AKIAIOSFODNN7EXAMPLE",
        ]

        for fixture in fixtures:
            with self.subTest(fixture=fixture):
                redacted, found = anonymization.mask_sensitive_data(fixture)
                self.assertTrue(found)
                for secret_fragment in (
                    "sk-openai", "sk-ant-", "AIza", "ghp_", "glpat-", "xoxb-", "sk-not-a-real-key", "AKIA",
                ):
                    if secret_fragment in fixture:
                        self.assertNotIn(secret_fragment, redacted)

    def test_representative_personal_and_infrastructure_values_are_redacted(self):
        fixture = (
            "email=person@example.com password: fake-password123 "
            "authorization=Bearer fakebearertoken123456 "
            "clientSecret=fake-client-secret123"
        )
        redacted, found = anonymization.mask_sensitive_data(fixture)
        self.assertTrue(found)
        self.assertNotIn("person@example.com", redacted)
        self.assertNotIn("fake-password123", redacted)
        self.assertNotIn("fakebearertoken123456", redacted)
        self.assertNotIn("fake-client-secret123", redacted)

    def test_multilingual_pii_and_credentials_are_redacted(self):
        fixture = (
            "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature "
            "password=supersecret senha=segredo contrasena=clave "
            "cpf=529.982.247-25 cnpj=11.222.333/0001-81 "
            "ssn=123-45-6789 dni=12345678Z cf=RSSMRA85T10A562S "
            "piva=00743110157 email=person@example.com "
            "br=(11) 98765-4321 us=202-555-0123 es=+34 912345678 it=+39 3331234567 "
            "https://user:secret@example.com/api"
        )
        redacted, found = anonymization.mask_sensitive_data(fixture)
        self.assertTrue(found)
        for secret in (
            "eyJhbGciOiJIUzI1NiJ9", "supersecret", "segredo", "clave",
            "529.982.247-25", "11.222.333/0001-81", "123-45-6789",
            "12345678Z", "RSSMRA85T10A562S", "00743110157",
            "person@example.com", "(11) 98765-4321", "202-555-0123",
            "912345678", "3331234567",
        ):
            self.assertNotIn(secret, redacted)

    def test_technical_identifiers_and_invalid_numbers_remain_intact(self):
        fixture = (
            "application-cron-29966020-45nts resourceVersion=29966020 "
            "2024-01-01T00:00:00Z 1704067200 "
            "4a6d1f3b-1f5a-4c1b-8e2b-123456789abc "
            "10.0.0.12 HTTP=404 stack trace at com.acme.App(App.java:42) "
            "cpf=111.111.111-11 cnpj=11.111.111/1111-11 "
            "ssn=000-12-3456 dni=12345678A cf=ABC12345A12A123A"
        )
        redacted, found = anonymization.mask_sensitive_data(fixture)
        self.assertEqual(redacted, fixture)
        self.assertFalse(found)

    def test_yaml_and_json_are_unchanged_by_file_processing(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            yaml_path = Path(tmp) / "resource.yaml"
            json_path = Path(tmp) / "resource.json"
            yaml_path.write_text("metadata:\n  name: pod-29966020\npassword: fake-password123\n", encoding="utf-8")
            json_path.write_text('{"password":"fake-password123","metadata":{"name":"pod-29966020"}}', encoding="utf-8")
            self.assertIn("[UNCHANGED]", anonymization.process_file(yaml_path))
            self.assertIn("[UNCHANGED]", anonymization.process_file(json_path))
            self.assertIn("fake-password123", yaml_path.read_text(encoding="utf-8"))
            self.assertIn("fake-password123", json_path.read_text(encoding="utf-8"))

    def test_environment_can_disable_or_select_locales(self):
        fixture = "529.982.247-25 email=person@example.com"
        with mock.patch.dict("os.environ", {"ENABLE_LOG_ANONYMIZATION": "false"}):
            redacted, found = anonymization.mask_sensitive_data(fixture)
            self.assertFalse(found)
            self.assertEqual(redacted, fixture)
        redacted, found = anonymization.mask_sensitive_data(fixture, locales=["en-US"])
        self.assertTrue(found)
        self.assertNotIn("person@example.com", redacted)

    def test_application_log_scope_preserves_other_artifacts_and_content(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log_path = root / "app-a" / "apps" / "api" / "pod-logs" / "pod" / "api.log"
            log_path.parent.mkdir(parents=True)
            log_path.write_text(
                "keep this line\nemail=person@example.com\n",
                encoding="utf-8",
            )
            text_path = root / "app-a" / "resources" / "report.txt"
            text_path.parent.mkdir(parents=True)
            text_path.write_text("email=resource@example.com\n", encoding="utf-8")
            yaml_path = root / "app-a" / "apps" / "api" / "deployment.yaml"
            yaml_path.write_text("metadata:\n  name: api\n", encoding="utf-8")

            count = anonymization.anonymize_application_logs(root)

            self.assertEqual(count, 1)
            self.assertEqual(
                log_path.read_text(encoding="utf-8"),
                "keep this line\nemail=<EMAIL_REDACTED>\n",
            )
            self.assertEqual(
                text_path.read_text(encoding="utf-8"),
                "email=resource@example.com\n",
            )
            self.assertEqual(
                yaml_path.read_text(encoding="utf-8"),
                "metadata:\n  name: api\n",
            )

    def test_application_log_failure_blocks_without_backup_or_partial_success(self):
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log_path = (
                root / "app-a" / "apps" / "api" / "pod-logs" / "pod" / "api.log"
            )
            log_path.parent.mkdir(parents=True)
            log_path.write_bytes(b"\xffemail=person@example.com")

            with self.assertRaises(RuntimeError):
                anonymization.anonymize_application_logs(root)

            marker = root / ".kubeoptix-collection-blocked.json"
            self.assertEqual(
                json.loads(marker.read_text(encoding="utf-8"))["code"],
                "ANONYMIZATION_FAILED",
            )
            self.assertEqual(
                log_path.read_bytes(),
                b"\xffemail=person@example.com",
            )
            self.assertEqual(list(log_path.parent.glob("*.bak")), [])

    def test_process_directory_reports_failures(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "invalid.txt").write_bytes(b"\xff")
            with mock.patch.object(anonymization, "show_progress"):
                self.assertEqual(anonymization.process_directory(root), 1)


if __name__ == "__main__":
    unittest.main()
