import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
from urllib.error import HTTPError, URLError


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "harvester_collection_settings",
    ROOT / "src/collection_settings.py",
)
settings = importlib.util.module_from_spec(spec)
spec.loader.exec_module(settings)


class Response:
    def __init__(self, payload: bytes, status: int = 200):
        self.payload = payload
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def read(self, size: int) -> bytes:
        return self.payload[:size]


class CollectionSettingsTests(unittest.TestCase):
    def test_empty_service_url_uses_default_contract_endpoint(self):
        with mock.patch.dict(
            "os.environ",
            {"CONFIGURATIONS_SERVICE_URL": ""},
        ):
            self.assertEqual(
                settings.settings_endpoint(),
                "http://configurations-api:8000/system-settings",
            )

    def test_true_and_false_are_loaded_from_required_boolean_contract(self):
        for value in (True, False):
            with self.subTest(value=value):
                response = Response(json.dumps({
                    "anonymizeApplicationLogs": value,
                }).encode())
                with mock.patch.object(settings, "urlopen", return_value=response) as request:
                    self.assertIs(settings.fetch_log_anonymization_setting(), value)
                self.assertEqual(
                    request.call_args.args[0].full_url,
                    "http://configurations-api:8000/system-settings",
                )

    def test_missing_non_boolean_and_invalid_json_are_contract_errors(self):
        responses = (
            b"{}",
            b'{"anonymizeApplicationLogs":"true"}',
            b"not-json",
            b"[]",
        )
        for payload in responses:
            with self.subTest(payload=payload):
                with mock.patch.object(
                    settings,
                    "urlopen",
                    return_value=Response(payload),
                ):
                    with self.assertRaises(settings.SettingsInvalidError) as context:
                        settings.fetch_log_anonymization_setting()
                self.assertEqual(context.exception.code, settings.SETTINGS_INVALID)

    def test_unavailable_timeout_and_404_are_unavailable(self):
        failures = (
            URLError("unavailable"),
            TimeoutError("timeout"),
            HTTPError(
                "http://configurations/system-settings",
                404,
                "not found",
                {},
                None,
            ),
        )
        for failure in failures:
            with self.subTest(failure=type(failure).__name__):
                with mock.patch.object(settings, "urlopen", side_effect=failure):
                    with self.assertRaises(settings.SettingsUnavailableError) as context:
                        settings.fetch_log_anonymization_setting()
                self.assertEqual(
                    context.exception.code,
                    settings.SETTINGS_UNAVAILABLE,
                )

    def test_guard_survives_and_can_be_cleared(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            token = settings.start_collection_guard(root)
            self.assertEqual(
                settings.read_collection_guard(root)["code"],
                "COLLECTION_INTERRUPTED",
            )
            settings.block_collection_guard(
                root,
                "ANONYMIZATION_FAILED",
                "failed",
                token,
            )
            self.assertEqual(
                settings.read_collection_guard(root)["code"],
                "ANONYMIZATION_FAILED",
            )
            settings.complete_collection_guard(root, token)
            self.assertIsNone(settings.read_collection_guard(root))

    def test_helm_exposes_configurations_connection(self):
        values = (
            ROOT / "helm/kubeoptix-harvester/values.example.yaml"
        ).read_text(encoding="utf-8")
        statefulset = (
            ROOT / "helm/kubeoptix-harvester/templates/statefulset.yaml"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "configurationsServiceUrl: http://configurations-api:8000",
            values,
        )
        self.assertIn("CONFIGURATIONS_SERVICE_URL", statefulset)
        self.assertIn(
            'default "http://configurations-api:8000"',
            statefulset,
        )
        self.assertIn("CONFIGURATIONS_SETTINGS_TIMEOUT_SECONDS", statefulset)


if __name__ == "__main__":
    unittest.main()
