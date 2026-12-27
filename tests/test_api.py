import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import zipfile

from fastapi import HTTPException


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("harvester_api", ROOT / "src/api.py")
api = importlib.util.module_from_spec(spec)
spec.loader.exec_module(api)


class AssessmentDownloadTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_assessment_dir = api.ASSESSMENT_DIR
        api.ASSESSMENT_DIR = Path(self.temp_dir.name) / "assessment"
        with api.collection_state_lock:
            self.original_state = api.collection_state.copy()
            api.collection_state.update(
                progress=0,
                running=False,
                state="idle",
                error=None,
                namespace_statuses=[],
            )

    def tearDown(self):
        api.ASSESSMENT_DIR = self.original_assessment_dir
        with api.collection_state_lock:
            api.collection_state.update(self.original_state)
        self.temp_dir.cleanup()

    def assert_api_error(self, status_code, code):
        with self.assertRaises(HTTPException) as context:
            api.download_assessment()
        self.assertEqual(context.exception.status_code, status_code)
        self.assertEqual(context.exception.detail["code"], code)

    def test_download_creates_zip_with_assessment_files(self):
        api.ASSESSMENT_DIR.mkdir()
        (api.ASSESSMENT_DIR / "app").mkdir()
        (api.ASSESSMENT_DIR / "app/report.json").write_text('{"status":"ok"}')

        response = api.download_assessment()

        archive_path = Path(response.path)
        try:
            self.assertEqual(response.media_type, "application/zip")
            self.assertTrue(response.filename.startswith("assessment-"))
            with zipfile.ZipFile(archive_path) as archive:
                self.assertEqual(archive.namelist(), ["app/report.json"])
                self.assertEqual(
                    archive.read("app/report.json"),
                    b'{"status":"ok"}',
                )
        finally:
            archive_path.unlink(missing_ok=True)

    def test_download_rejects_running_collection(self):
        api.collection_state["running"] = True
        self.assert_api_error(409, api.ASSESSMENT_COLLECTION_RUNNING)

    def test_assessment_listing_rejects_running_collection(self):
        api.ASSESSMENT_DIR.mkdir()
        api.collection_state["running"] = True
        with self.assertRaises(HTTPException) as context:
            api.assessment_tree()
        self.assertEqual(context.exception.status_code, 409)
        self.assertEqual(context.exception.detail["code"], api.ASSESSMENT_COLLECTION_RUNNING)

    def test_assessment_listing_after_collection(self):
        api.ASSESSMENT_DIR.mkdir()
        (api.ASSESSMENT_DIR / "report.json").write_text("{}")
        self.assertEqual(api.assessment_tree()["children"],
                         [{"name": "report.json", "type": "file"}])

    def test_download_rejects_missing_directory(self):
        self.assert_api_error(404, api.ASSESSMENT_NOT_FOUND)

    def test_download_rejects_empty_directory(self):
        api.ASSESSMENT_DIR.mkdir()
        (api.ASSESSMENT_DIR / "empty").mkdir()
        self.assert_api_error(422, api.ASSESSMENT_EMPTY)

    def test_download_ignores_symbolic_links(self):
        api.ASSESSMENT_DIR.mkdir()
        target = Path(self.temp_dir.name) / "outside.txt"
        target.write_text("private")
        (api.ASSESSMENT_DIR / "outside.txt").symlink_to(target)

        self.assert_api_error(422, api.ASSESSMENT_EMPTY)

    def test_assessment_endpoints_reject_blocked_artifacts(self):
        api.ASSESSMENT_DIR.mkdir()
        (api.ASSESSMENT_DIR / ".kubeoptix-collection-blocked.json").write_text(
            '{"code":"ANONYMIZATION_FAILED","message":"Anonymization failed"}',
        )

        with self.assertRaises(HTTPException) as listing_error:
            api.assessment_tree()
        self.assertEqual(listing_error.exception.status_code, 503)
        self.assertEqual(listing_error.exception.detail["code"], api.ANONYMIZATION_FAILED)
        self.assert_api_error(503, api.ANONYMIZATION_FAILED)

    def test_cleanup_removes_block_and_resets_status(self):
        api.ASSESSMENT_DIR.mkdir()
        (api.ASSESSMENT_DIR / ".kubeoptix-collection-blocked.json").write_text("{}")
        with api.collection_state_lock:
            api.collection_state.update(
                progress=45,
                running=False,
                state="failed",
                error={"code": api.ANONYMIZATION_FAILED, "message": "failed"},
            )

        response = api.cleanup_assessment_data()

        self.assertEqual(response.deleted_items, 1)
        self.assertFalse(api.read_collection_guard(api.ASSESSMENT_DIR))
        self.assertEqual(api.collection_status_details(), {
            "state": "idle", "progress": 0, "error": None, "namespace_statuses": [],
        })

    def test_interrupted_collection_survives_restart_in_detailed_status(self):
        api.ASSESSMENT_DIR.mkdir()
        api.start_collection_guard(api.ASSESSMENT_DIR)
        with api.collection_state_lock:
            api.collection_state.update(
                progress=0,
                running=False,
                state="idle",
                error=None,
                namespace_statuses=[],
            )

        self.assertEqual(api.collection_status_details(), {
            "state": "failed",
            "progress": 0,
            "error": {
                "code": "COLLECTION_INTERRUPTED",
                "message": (
                    "Assessment artifacts are blocked because collection was "
                    "interrupted; clean or rerun collection"
                ),
            },
            "namespace_statuses": [],
        })


class CollectionStatusTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_assessment_dir = api.ASSESSMENT_DIR
        api.ASSESSMENT_DIR = Path(self.temp_dir.name) / "assessment"
        with api.collection_state_lock:
            self.original_state = api.collection_state.copy()
            api.collection_state.update(
                progress=0,
                running=False,
                state="idle",
                error=None,
                namespace_statuses=[],
            )

    def tearDown(self):
        api.ASSESSMENT_DIR = self.original_assessment_dir
        with api.collection_state_lock:
            api.collection_state.update(self.original_state)
        self.temp_dir.cleanup()

    def test_collection_transitions_and_legacy_progress(self):
        self.assertEqual(api.collection_status_details(), {
            "state": "idle", "progress": 0, "error": None, "namespace_statuses": [],
        })
        tasks = mock.Mock()
        with (
            mock.patch.object(api.os.path, "isfile", return_value=True),
            mock.patch.object(api, "fetch_log_anonymization_setting", return_value=True),
        ):
            api.collect(api.CollectRequest(namespaces="test"), tasks)
        self.assertEqual(api.collection_status_details(), {
            "state": "running",
            "progress": 0,
            "error": None,
            "namespace_statuses": [{"namespace": "test", "status": "pending"}],
        })
        process = mock.Mock(stdout=iter([
            "[NAMESPACE_STATUS] test running\n",
            "[NAMESPACE_STATUS] test completed\n",
            "[PROGRESS] 100\n",
        ]), **{"wait.return_value": 0})

        def wait():
            self.assertEqual(api.collection_status_details(), {
                "state": "running",
                "progress": 99,
                "error": None,
                "namespace_statuses": [{"namespace": "test", "status": "completed"}],
            })
            return 0

        process.wait.side_effect = wait
        with mock.patch.object(api.subprocess, "Popen", return_value=process):
            api.run_collection("test", True)
        self.assertEqual(api.collection_status(), 100)
        self.assertEqual(api.collection_status_details(), {
            "state": "completed",
            "progress": 100,
            "error": None,
            "namespace_statuses": [{"namespace": "test", "status": "completed"}],
        })

    def test_collection_failure_does_not_report_completion(self):
        with api.collection_state_lock:
            api.collection_state.update(
                progress=100,
                running=True,
                state="running",
                error=None,
                namespace_statuses=[
                    {"namespace": "complete", "status": "pending"},
                    {"namespace": "failed", "status": "pending"},
                    {"namespace": "pending", "status": "pending"},
                ],
            )
        process = mock.Mock(stdout=iter([
            "[NAMESPACE_STATUS] complete running\n",
            "[NAMESPACE_STATUS] complete completed\n",
            "[NAMESPACE_STATUS] failed running\n",
            "[NAMESPACE_STATUS] failed failed\n",
        ]), **{"wait.return_value": 1})
        with mock.patch.object(api.subprocess, "Popen", return_value=process):
            api.run_collection("complete failed pending", False)
        self.assertEqual(api.collection_status_details(), {
            "state": "failed", "progress": 99,
            "error": {"code": "COLLECTION_FAILED", "message": "Collection script failed"},
            "namespace_statuses": [
                {"namespace": "complete", "status": "completed"},
                {"namespace": "failed", "status": "failed"},
                {"namespace": "pending", "status": "unavailable"},
            ],
        })

    def test_namespace_statuses_are_incremental_during_collection(self):
        with api.collection_state_lock:
            api.collection_state.update(
                progress=0,
                running=True,
                state="running",
                error=None,
                namespace_statuses=[
                    {"namespace": "first", "status": "pending"},
                    {"namespace": "second", "status": "pending"},
                ],
            )

        def output():
            yield "[NAMESPACE_STATUS] first running\n"
            yield "[NAMESPACE_STATUS] first completed\n"
            self.assertEqual(
                api.collection_status_details()["namespace_statuses"],
                [
                    {"namespace": "first", "status": "completed"},
                    {"namespace": "second", "status": "pending"},
                ],
            )
            yield "[NAMESPACE_STATUS] second running\n"

        process = mock.Mock(stdout=output(), **{"wait.return_value": 0})
        with mock.patch.object(api.subprocess, "Popen", return_value=process):
            api.run_collection("first second", False)

    def test_collection_start_failure_is_reported(self):
        with mock.patch.object(api.subprocess, "Popen", side_effect=OSError("unavailable")):
            api.run_collection("test", False)
        self.assertEqual(api.collection_status_details()["state"], "failed")
        self.assertEqual(api.collection_status_details()["error"]["code"], "COLLECTION_FAILED")

    def test_collection_settings_failure_returns_structured_503(self):
        tasks = mock.Mock()
        for error, expected_code in (
            (api.SettingsUnavailableError("unavailable"), api.SETTINGS_UNAVAILABLE),
            (api.SettingsInvalidError("invalid"), api.SETTINGS_INVALID),
        ):
            with self.subTest(code=expected_code):
                with (
                    mock.patch.object(api.os.path, "isfile", return_value=True),
                    mock.patch.object(
                        api,
                        "fetch_log_anonymization_setting",
                        side_effect=error,
                    ),
                ):
                    with self.assertRaises(HTTPException) as context:
                        api.collect(api.CollectRequest(namespaces="test"), tasks)
                self.assertEqual(context.exception.status_code, 503)
                self.assertEqual(context.exception.detail["code"], expected_code)
                self.assertFalse(api.collection_state["running"])
        tasks.add_task.assert_not_called()

    def test_setting_is_captured_once_per_collection(self):
        tasks = mock.Mock()
        with (
            mock.patch.object(api.os.path, "isfile", return_value=True),
            mock.patch.object(
                api,
                "fetch_log_anonymization_setting",
                side_effect=(True, False),
            ) as fetch,
        ):
            api.collect(api.CollectRequest(namespaces="one"), tasks)
            with api.collection_state_lock:
                api.collection_state.update(running=False, state="completed")
            api.collect(api.CollectRequest(namespaces="two"), tasks)
        self.assertEqual(fetch.call_count, 2)
        self.assertEqual(tasks.add_task.call_args_list, [
            mock.call(api.run_collection, "one", True),
            mock.call(api.run_collection, "two", False),
        ])

    def test_anonymization_failure_blocks_artifacts_and_never_reaches_100(self):
        with api.collection_state_lock:
            api.collection_state.update(progress=99, running=True, state="running", error=None)
        process = mock.Mock(stdout=iter(["[PROGRESS] 100\n"]), **{"wait.return_value": 1})
        with mock.patch.object(api.subprocess, "Popen", return_value=process):
            api.run_collection("test", True)

        details = api.collection_status_details()
        self.assertEqual(details["state"], "failed")
        self.assertEqual(details["progress"], 99)
        self.assertEqual(details["error"]["code"], api.ANONYMIZATION_FAILED)
        self.assertEqual(api.read_collection_guard(api.ASSESSMENT_DIR), details["error"])

    def test_blocked_collection_requires_anonymized_retry_or_cleanup(self):
        api.ASSESSMENT_DIR.mkdir()
        api.block_collection_guard(
            api.ASSESSMENT_DIR,
            api.ANONYMIZATION_FAILED,
            "failed",
        )
        tasks = mock.Mock()
        with (
            mock.patch.object(api.os.path, "isfile", return_value=True),
            mock.patch.object(api, "fetch_log_anonymization_setting", return_value=False),
        ):
            with self.assertRaises(HTTPException) as context:
                api.collect(api.CollectRequest(namespaces="test"), tasks)
        self.assertEqual(context.exception.status_code, 409)
        self.assertEqual(context.exception.detail["code"], api.ASSESSMENT_BLOCKED)
        tasks.add_task.assert_not_called()


if __name__ == "__main__":
    unittest.main()
