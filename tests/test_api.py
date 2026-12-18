import importlib.util
from pathlib import Path
import tempfile
import unittest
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
            api.collection_state["running"] = False

    def tearDown(self):
        api.ASSESSMENT_DIR = self.original_assessment_dir
        with api.collection_state_lock:
            api.collection_state["running"] = False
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


if __name__ == "__main__":
    unittest.main()
