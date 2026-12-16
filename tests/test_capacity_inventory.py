import importlib.util
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "capacity_inventory", ROOT / "src/capacity_inventory.py"
)
capacity = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capacity)


def completed(payload, returncode=0, stderr=""):
    return subprocess.CompletedProcess(
        args=[], returncode=returncode, stdout=json.dumps(payload), stderr=stderr
    )


class CapacityInventoryTests(unittest.TestCase):
    @patch.object(capacity.subprocess, "run")
    def test_inventory_separates_quota_spec_and_status_and_captures_admitted_values(self, run):
        quota = {
            "kind": "ResourceQuota",
            "apiVersion": "v1",
            "metadata": {
                "name": "app-quota",
                "resourceVersion": "42",
                "creationTimestamp": "2026-12-01T10:00:00Z",
            },
            "spec": {"hard": {
                "requests.cpu": "4",
                "requests.memory": "8Gi",
                "requests.storage": "100Gi",
                "pods": "20",
                "count/configmaps": "30",
            }},
            "status": {
                "hard": {"requests.cpu": "4", "requests.memory": "8Gi"},
                "used": {
                    "requests.cpu": "1500m",
                    "requests.memory": "2Gi",
                    "requests.storage": "10Gi",
                    "pods": "3",
                    "count/configmaps": "5",
                },
            },
        }
        limit_range = {
            "kind": "LimitRange",
            "apiVersion": "v1",
            "metadata": {"name": "container-defaults", "resourceVersion": "9"},
            "spec": {"limits": [{
                "type": "Container",
                "default": {"cpu": "1", "memory": "512Mi"},
                "defaultRequest": {"cpu": "250m", "memory": "128Mi"},
                "max": {"cpu": "2", "memory": "1Gi"},
                "min": {"cpu": "100m", "memory": "64Mi"},
            }]},
        }
        pod = {
            "kind": "Pod",
            "apiVersion": "v1",
            "metadata": {"name": "app-pod", "resourceVersion": "77"},
            "spec": {
                "containers": [{
                    "name": "app",
                    "resources": {
                        "requests": {"cpu": "250m", "memory": "128Mi"},
                        "limits": {"cpu": "1", "memory": "512Mi"},
                    },
                }],
                "initContainers": [{
                    "name": "init",
                    "resources": {"requests": {"cpu": "100m"}},
                }],
                "ephemeralContainers": [{"name": "debug"}],
            },
        }
        run.side_effect = [
            completed({"items": [quota]}),
            completed({"items": [limit_range]}),
            completed({"items": [pod]}),
        ]

        report = capacity.collect_inventory("app")

        quota_report = report["resource_quotas"]
        self.assertEqual(quota_report["status"], "configured")
        self.assertEqual(
            quota_report["items"][0]["spec"]["hard"]["requests.cpu"], "4"
        )
        self.assertEqual(
            quota_report["items"][0]["status"]["hard"]["requests.cpu"], "4"
        )
        self.assertEqual(
            quota_report["items"][0]["status"]["used"]["requests.cpu"], "1500m"
        )
        self.assertEqual(
            quota_report["items"][0]["status"]["used"]["count/configmaps"], "5"
        )
        self.assertEqual(
            report["limit_ranges"]["items"][0]["spec"]["limits"][0]["defaultRequest"]["cpu"],
            "250m",
        )
        self.assertEqual(
            report["admitted_pod_resources"][0]["observation_stage"], "after_admission"
        )
        containers = report["admitted_pod_resources"][0]["containers"]
        self.assertEqual(containers[0]["requests"]["cpu"], "250m")
        self.assertEqual(containers[0]["limits"]["memory"], "512Mi")
        self.assertEqual(containers[1]["type"], "initContainer")
        self.assertEqual(containers[2]["type"], "ephemeralContainer")
        self.assertEqual(
            report["admitted_pod_resources"][0]["source"]["resource_version"], "77"
        )
        self.assertTrue(report["collected_at"].endswith("Z"))
        self.assertEqual([call.args[0][2] for call in run.call_args_list], [
            "resourcequotas", "limitranges", "pods",
        ])

    @patch.object(capacity.subprocess, "run")
    def test_inventory_explicitly_reports_missing_quotas(self, run):
        run.side_effect = [
            completed({"items": []}),
            completed({"items": []}),
            completed({"items": []}),
        ]

        report = capacity.collect_inventory("app")

        self.assertEqual(report["resource_quotas"], {
            "status": "not_configured", "items": [],
        })
        self.assertEqual(report["limit_ranges"]["status"], "not_configured")
        self.assertEqual(
            [source["resource"] for source in report["sources"]],
            ["resourcequotas", "limitranges", "pods"],
        )

    @patch.object(capacity.subprocess, "run")
    def test_failed_resource_read_does_not_appear_as_missing_quota(self, run):
        run.return_value = completed({}, returncode=1, stderr="Forbidden: secret-token")

        with self.assertRaisesRegex(RuntimeError, "Could not read resourcequotas.*Forbidden") as error:
            capacity.collect_inventory("app")
        self.assertNotIn("secret-token", str(error.exception))


if __name__ == "__main__":
    unittest.main()
