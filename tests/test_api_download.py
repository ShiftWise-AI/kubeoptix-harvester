import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from fastapi.testclient import TestClient

from src import api


class AssessmentDownloadTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name) / "assessment"
        self.root.mkdir()
        self.path_patch = patch.object(api, "ASSESSMENT_DIR", self.root)
        self.path_patch.start()
        self.client = TestClient(api.app)

    def tearDown(self):
        self.path_patch.stop()
        self.directory.cleanup()

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def test_download_filters_secrets_without_modifying_source(self):
        self.write("ns/resources/secrets/hidden.yaml", "hidden")
        self.write("ns/resources/other.yaml", "kind: Secret\ndata:\n  value: hidden\n")
        self.write("ns/resources/list.yaml", "items:\n- kind: Secret\n  data:\n    x: hidden\n")
        self.write("ns/resources/secret.json", '{"kind": "Secret", "data": {"x": "hidden"}}')
        self.write("ns/resources/certificates/cert.txt", "subject=public-certificate\n")
        original = (
            "kind: Route\npassword: very-secret\n"
            "privateKey: |\n  private-value\n  other-line\n"
            "secret:\n  nested: nested-secret\n"
            "spec:\n  host: example.test\n"
            "  env:\n  - name: API_KEY\n    value: env-secret\n"
            "key: |\n  -----BEGIN PRIVATE KEY-----\n  private-pem\n"
            "  -----END PRIVATE KEY-----\n"
        )
        self.write("ns/apps/route.yaml", original)
        self.write("ns/resources/evidence.json", json.dumps({
            "certificate_evidence": {"subject": "public-certificate"},
            "password": "json-secret",
            "env": [{"name": "APP_TOKEN", "value": "env-json-secret"}],
        }))
        (self.root / "binary.dat").write_bytes(b"\x00secret")
        (self.root / "link").symlink_to(self.root / "ns" / "apps" / "route.yaml")

        response = self.client.get("/assessment/download")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["content-type"], "application/zip")
        self.assertIn("assessment.zip", response.headers["content-disposition"])
        with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
            self.assertEqual(set(archive.namelist()), {
                "assessment/ns/apps/route.yaml",
                "assessment/ns/resources/certificates/cert.txt",
                "assessment/ns/resources/evidence.json",
            })
            route = archive.read("assessment/ns/apps/route.yaml").decode()
            self.assertIn("host: example.test", route)
            for value in ("very-secret", "private-value", "other-line", "nested-secret",
                          "env-secret", "private-pem"):
                self.assertNotIn(value, route)
            evidence = json.loads(archive.read("assessment/ns/resources/evidence.json"))
            self.assertEqual(evidence["certificate_evidence"]["subject"], "public-certificate")
            self.assertEqual(evidence["password"], "[REDACTED]")
            self.assertEqual(evidence["env"][0]["value"], "[REDACTED]")
        self.assertEqual((self.root / "ns/apps/route.yaml").read_text(), original)

    def test_incomplete_private_key_is_excluded(self):
        self.write("incomplete.log", "-----BEGIN PRIVATE KEY-----\nprivate-value")
        response = self.client.get("/assessment/download")
        with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
            self.assertEqual(archive.namelist(), [])

    def test_missing_directory_and_running_collection(self):
        with patch.object(api, "ASSESSMENT_DIR", self.root / "missing"):
            self.assertEqual(self.client.get("/assessment/download").status_code, 404)
        with patch.dict(api.collection_state, {"running": True}):
            self.assertEqual(self.client.get("/assessment/download").status_code, 409)

    def test_archive_errors_are_reported(self):
        with patch.object(api, "create_assessment_archive", side_effect=OSError("read failed")):
            self.assertEqual(self.client.get("/assessment/download").status_code, 500)


if __name__ == "__main__":
    unittest.main()
