import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import log_sampling

POD = {
    "metadata": {"name": "web-abc", "labels": {"app": "web"},
                 "ownerReferences": [{"kind": "ReplicaSet", "name": "web-5d8f7c9b6", "controller": True}]},
    "spec": {"containers": [{"name": "app"}, {"name": "side"}, {"name": "late"}]},
    "status": {"phase": "Running", "containerStatuses": [
        {"name": "late", "state": {"waiting": {"reason": "ContainerCreating"}}}]},
}
LOG = ("2024-01-01T00:00:00Z INFO Starting server\n"
       "2024-01-01T00:00:01Z ERROR boom token=abc123 Bearer xyz\n"
       "2024-01-01T00:00:02Z openai_key=sk-openai1234567890abcdefghijklmnop\n"
       "2024-01-01T00:00:03Z anthropic_key=sk-ant-anthropic1234567890abcdefghij\n"
       "2024-01-01T00:00:04Z google_key=AIza1234567890abcdefghijklmnop\n"
       "2024-01-01T00:00:01Z   at com.x.Y(Y.java:1)\n")


def fake_oc(arguments):
    if arguments[0] == "get":
        return 0, json.dumps({"items": [POD]}), ""
    if "app" == arguments[arguments.index("-c") + 1]:
        return 0, LOG, ""
    return 1, "", "Error from server (Forbidden)"


class LogSamplingTest(unittest.TestCase):
    def test_statuses_and_redaction(self):
        with (
            TemporaryDirectory() as tmp,
            mock.patch.object(log_sampling, "run_oc", fake_oc),
            mock.patch.dict("os.environ", {"ENABLE_LOG_ANONYMIZATION": "true"}),
        ):
            report, _ = log_sampling.collect("ns", Path(tmp), 3)
            by_name = {c["container"]: c for c in report["pods"][0]["containers"]}
            self.assertEqual(report["status"], "partial")
            self.assertEqual(by_name["side"]["reason"], "forbidden_or_unauthorized")
            self.assertEqual(by_name["late"]["status"], "not_enabled")
            self.assertTrue(by_name["app"]["truncated"])
            self.assertEqual(by_name["app"]["levels"]["ERROR"], 1)
            self.assertEqual(len(by_name["app"]["stack_traces"]), 1)
            self.assertEqual(report["pods"][0]["workload"], {"kind": "Deployment", "name": "web"})
            text = Path(by_name["app"]["artifact"]).read_text()
            self.assertIn("abc123", text)
            log_sampling.anonymize_application_logs(Path(tmp))
            text = Path(by_name["app"]["artifact"]).read_text()
            self.assertNotIn("abc123", text)
            self.assertNotIn("xyz", text)
            self.assertNotIn("sk-openai", text)
            self.assertNotIn("sk-ant-", text)
            self.assertNotIn("AIza", text)

    def test_disabled_setting_preserves_collected_log_content(self):
        with (
            TemporaryDirectory() as tmp,
            mock.patch.object(log_sampling, "run_oc", fake_oc),
            mock.patch.dict("os.environ", {"ENABLE_LOG_ANONYMIZATION": "false"}),
        ):
            report, _ = log_sampling.collect("ns", Path(tmp), 3)
            artifact = report["pods"][0]["containers"][0]["artifact"]
            self.assertEqual(Path(artifact).read_text(), LOG)

    def test_empty_vs_not_enabled(self):
        with TemporaryDirectory() as tmp:
            with mock.patch.object(log_sampling, "run_oc", lambda a: (0, json.dumps({"items": []}), "")):
                self.assertEqual(log_sampling.collect("ns", Path(tmp), 3)[0]["status"], "not_enabled")
            with mock.patch.object(log_sampling, "run_oc",
                                   lambda a: (0, json.dumps({"items": [POD]}), "") if a[0] == "get" else (0, "", "")):
                self.assertEqual(log_sampling.collect("ns", Path(tmp), 3)[0]["status"], "empty")


if __name__ == "__main__":
    unittest.main()
