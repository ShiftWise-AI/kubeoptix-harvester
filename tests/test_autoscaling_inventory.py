import importlib.util
import json
import os
from datetime import datetime, timedelta
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "autoscaling_inventory", ROOT / "src/autoscaling_inventory.py"
)
autoscaling = importlib.util.module_from_spec(spec)
spec.loader.exec_module(autoscaling)


def obj(kind, name, spec=None, status=None, **metadata):
    return {
        "kind": kind, "apiVersion": "test/v1",
        "metadata": {"name": name, "namespace": "app", "uid": name + "-uid", **metadata},
        "spec": spec or {}, "status": status or {},
    }


def response(payload=None, returncode=0, stderr=""):
    return subprocess.CompletedProcess([], returncode, json.dumps(payload), stderr)


class AutoscalingInventoryTests(unittest.TestCase):
    def fixtures(self):
        metrics = [
            {"type": "Resource", "resource": {"name": "cpu", "current": {"averageUtilization": 72}}},
            {"type": "Resource", "resource": {"name": "memory", "current": {"averageValue": "200Mi"}}},
            {"type": "Pods", "pods": {"metric": {"name": "requests"}, "current": {"averageValue": "5"}}},
            {"type": "External", "external": {"metric": {"name": "queue"}, "current": {"value": "3"}}},
        ]
        hpa = obj("HorizontalPodAutoscaler", "web-hpa", {
            "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"},
            "behavior": {"scaleDown": {"stabilizationWindowSeconds": 300}},
            "metrics": metrics,
        }, {
            "currentReplicas": 3, "desiredReplicas": 4, "currentMetrics": metrics,
            "conditions": [{"type": "AbleToScale", "status": "True"}],
            "lastScaleTime": "2026-12-17T00:00:00Z",
        })
        pdb = obj("PodDisruptionBudget", "web-pdb", {
            "selector": {"matchLabels": {"app": "web"},
                         "matchExpressions": [{"key": "tier", "operator": "In", "values": ["api"]}]},
        }, {"disruptionsAllowed": 1, "expectedPods": 3, "currentHealthy": 3, "desiredHealthy": 2})
        vpa = obj("VerticalPodAutoscaler", "web-vpa", {
            "targetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"},
            "updatePolicy": {"updateMode": "Auto"},
        }, {"recommendation": {"containerRecommendations": [{
            "containerName": "web", "target": {"cpu": "500m"},
            "lowerBound": {"cpu": "100m"}, "upperBound": {"cpu": "1"},
        }]}})
        deployment = obj("Deployment", "web", {
            "replicas": 3, "selector": {"matchLabels": {"app": "web"}},
            "template": {"spec": {"containers": [{"env": [{"value": "do-not-export"}]}]}},
        }, {"replicas": 3, "readyReplicas": 3})
        pod = obj("Pod", "web-1", labels={"app": "web", "tier": "api"},
                  ownerReferences=[{"kind": "ReplicaSet", "name": "web-rs", "uid": "web-rs-uid"}])
        rs = obj("ReplicaSet", "web-rs", {"replicas": 3}, {"replicas": 3},
                 ownerReferences=[{"kind": "Deployment", "name": "web", "uid": "web-uid"}])
        return {
            "horizontalpodautoscalers.v2.autoscaling": [hpa],
            "poddisruptionbudgets.policy": [pdb],
            "verticalpodautoscalers.autoscaling.k8s.io": [vpa],
            "deployments.apps": [deployment], "replicasets.apps": [rs], "pods": [pod],
        }

    def mock_oc(self, fixtures):
        def run(args, **kwargs):
            return response({"items": fixtures.get(args[2], [])})
        return run

    @patch.object(autoscaling.subprocess, "run")
    def test_snapshot_and_history_preserve_metrics_correlation_and_freshness(self, run):
        fixtures = self.fixtures()
        run.side_effect = self.mock_oc(fixtures)
        snapshot, history, incomplete = autoscaling.collect_inventory("app", "run1")
        self.assertFalse(incomplete)
        resources = snapshot["resources"]
        hpa = resources["hpas"]["items"][0]
        self.assertEqual(hpa["status"], fixtures["horizontalpodautoscalers.v2.autoscaling"][0]["status"])
        self.assertEqual(hpa["spec"]["behavior"]["scaleDown"]["stabilizationWindowSeconds"], 300)
        self.assertEqual(history["observations"][0]["status"], hpa["status"])
        self.assertNotIn("history", snapshot)
        pdb = resources["pdbs"]["items"][0]
        self.assertEqual(pdb["status"]["disruptionsAllowed"], 1)
        self.assertEqual(pdb["status"]["currentHealthy"], 3)
        self.assertEqual(pdb["status"]["desiredHealthy"], 2)
        self.assertEqual(pdb["status"]["expectedPods"], 3)
        self.assertEqual(pdb["spec"]["selector"]["matchLabels"]["app"],
                         resources["pods"]["items"][0]["metadata"]["labels"]["app"])
        deployment = resources["deployments"]["items"][0]
        self.assertEqual(hpa["spec"]["scaleTargetRef"]["name"], deployment["metadata"]["name"])
        self.assertEqual(resources["replicasets"]["items"][0]["metadata"]["ownerReferences"][0]["uid"],
                         deployment["metadata"]["uid"])
        self.assertEqual(resources["pods"]["items"][0]["metadata"]["ownerReferences"][0]["uid"],
                         resources["replicasets"]["items"][0]["metadata"]["uid"])
        self.assertEqual(deployment["spec"]["replicas"], 3)
        self.assertNotIn("do-not-export", json.dumps(snapshot))
        vpa = resources["vpas"]["items"][0]
        self.assertEqual(vpa["spec"]["updatePolicy"]["updateMode"], "Auto")
        self.assertEqual(set(vpa["status"]["recommendation"]["containerRecommendations"][0]),
                         {"containerName", "target", "lowerBound", "upperBound"})
        for resource in resources.values():
            for item in resource["items"]:
                observed = datetime.fromisoformat(item["observed_at"].replace("Z", "+00:00"))
                expires = datetime.fromisoformat(item["freshness"]["expires_at"].replace("Z", "+00:00"))
                self.assertEqual(expires - observed, timedelta(hours=24))
                self.assertEqual(item["freshness"]["observed_at"], item["observed_at"])

    @patch.object(autoscaling.subprocess, "run")
    def test_optional_missing_api_and_failed_source_are_distinct(self, run):
        def oc(args, **kwargs):
            if args[2].startswith("verticalpodautoscalers"):
                return response(returncode=1, stderr="the server doesn't have a resource type")
            if args[2].startswith("poddisruptionbudgets"):
                return response(returncode=1, stderr="Forbidden: sensitive details")
            return response({"items": []})
        run.side_effect = oc
        snapshot, history, incomplete = autoscaling.collect_inventory("app", "run1")
        self.assertTrue(incomplete)
        self.assertEqual(snapshot["resources"]["vpas"]["status"], "not_available")
        self.assertEqual(snapshot["resources"]["pdbs"]["status"], "not_authorized")
        self.assertIsNone(snapshot["resources"]["pdbs"]["items"])
        self.assertNotIn("sensitive details", json.dumps(snapshot))
        self.assertEqual(history["observations"], [])

    @patch.object(autoscaling.subprocess, "run")
    def test_run_files_are_separate_and_retained_across_collections(self, run):
        run.side_effect = self.mock_oc(self.fixtures())
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(sys, "argv", ["autoscaling_inventory.py", "-n", "app", "-o", directory]):
                self.assertEqual(autoscaling.main(), 0)
                self.assertEqual(autoscaling.main(), 0)
            runs = list((Path(directory) / "app/resources/autoscaling").glob("run-*"))
            self.assertEqual(len(runs), 2)
            for run_dir in runs:
                snapshot = json.loads((run_dir / "snapshot.json").read_text())
                history = json.loads((run_dir / "history.json").read_text())
                self.assertEqual(snapshot["run_id"], history["run_id"])
                self.assertEqual(len(history["observations"]), 1)

    @patch.object(autoscaling.subprocess, "run")
    def test_malformed_hpa_response_is_not_empty_history(self, run):
        run.side_effect = lambda args, **kwargs: response(
            {"wrong": []} if args[2].startswith("horizontalpodautoscalers") else {"items": []}
        )
        snapshot, history, incomplete = autoscaling.collect_inventory("app", "run1")
        self.assertTrue(incomplete)
        self.assertEqual(snapshot["resources"]["hpas"]["status"], "failed")
        self.assertIsNone(history["observations"])

    def test_standalone_collection_records_partial_evidence_and_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            oc = root / "oc"
            oc.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "a = sys.argv[1:]\n"
                "if a[:3] == ['get', 'namespace', 'kube-system']:\n"
                " print('cluster-123')\n"
                "elif a[:2] == ['version', '--client']:\n"
                " print(json.dumps({'clientVersion': {'gitVersion': 'v4.16'}}))\n"
                "elif a[1].startswith('verticalpodautoscalers'):\n"
                " print(\"the server doesn't have a resource type\", file=sys.stderr); sys.exit(1)\n"
                "elif a[1].startswith('poddisruptionbudgets'):\n"
                " print('Forbidden: sensitive details', file=sys.stderr); sys.exit(1)\n"
                "else:\n"
                " print(json.dumps({'items': []}))\n"
            )
            oc.chmod(0o700)
            output = root / "output"
            result = subprocess.run(
                [sys.executable, str(ROOT / "src/autoscaling_inventory.py"),
                 "-n", "app", "-o", str(output)],
                env={**os.environ, "PATH": f"{root}{os.pathsep}{os.environ['PATH']}"},
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            snapshot = json.loads(next(output.glob("app/resources/autoscaling/run-*/snapshot.json")).read_text())
            history = json.loads(next(output.glob("app/resources/autoscaling/run-*/history.json")).read_text())
            manifest = json.loads(next(output.glob("_collection-metadata/run-*/manifest.json")).read_text())
            self.assertEqual(snapshot["resources"]["vpas"]["status"], "not_available")
            self.assertEqual(snapshot["resources"]["pdbs"]["status"], "not_authorized")
            self.assertEqual(history["status"], "empty")
            self.assertEqual(manifest["collection_status"], "incomplete")
            artifacts = {Path(item["path"]).name: item for item in manifest["artifacts"]}
            self.assertEqual(set(artifacts), {"snapshot.json", "history.json"})
            self.assertEqual(artifacts["snapshot.json"]["producer"], "src/autoscaling_inventory.py")
            self.assertNotIn("sensitive details", json.dumps(manifest))


if __name__ == "__main__":
    unittest.main()
