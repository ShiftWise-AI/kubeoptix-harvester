import importlib.util
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "storage_inventory", ROOT / "src/storage_inventory.py"
)
storage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(storage)


def completed(payload, returncode=0, stderr=""):
    return subprocess.CompletedProcess(
        args=[], returncode=returncode, stdout=json.dumps(payload), stderr=stderr
    )


class StorageInventoryTests(unittest.TestCase):
    @patch.object(storage.subprocess, "run")
    def test_inventory_correlates_claims_and_redacts_volume_secrets(self, run):
        private_handle = "sensitive-volume-handle"
        private_error = "attachment-private-message"
        run.side_effect = [
            completed({"items": [{
                "metadata": {"name": "data"},
                "spec": {
                    "accessModes": ["ReadWriteOnce"],
                    "resources": {"requests": {"storage": "20Gi"}},
                    "storageClassName": "fast",
                    "volumeName": "pv-data",
                },
                "status": {"phase": "Bound", "capacity": {"storage": "20Gi"}},
            }]}),
            completed({"items": [{
                "metadata": {"name": "app"},
                "spec": {
                    "nodeName": "worker-a",
                    "volumes": [{"persistentVolumeClaim": {"claimName": "data"}}],
                },
                "status": {"phase": "Running"},
            }]}),
            completed({"items": [{
                "metadata": {"name": "daily"},
                "spec": {
                    "source": {"persistentVolumeClaimName": "data"},
                    "volumeSnapshotClassName": "snapclass",
                },
                "status": {
                    "readyToUse": True,
                    "restoreSize": "20Gi",
                    "boundVolumeSnapshotContentName": "snapshot-content",
                    "error": {"message": private_error},
                },
            }]}),
            completed({"items": [{
                "metadata": {"name": "backup"},
                "status": {"phase": "Completed"},
            }]}),
            completed({"items": [{
                "metadata": {"name": "restore"},
                "status": {"phase": "Completed"},
            }]}),
            completed({"items": [{
                "metadata": {"name": "pv-data"},
                "spec": {
                    "capacity": {"storage": "20Gi"},
                    "accessModes": ["ReadWriteOnce"],
                    "storageClassName": "fast",
                    "claimRef": {"namespace": "app", "name": "data"},
                    "nodeAffinity": {"required": {"nodeSelectorTerms": [{
                        "matchExpressions": [{
                            "key": "topology.kubernetes.io/zone", "values": ["zone-a"],
                        }],
                    }]}},
                    "csi": {
                        "driver": "csi.example.test",
                        "volumeHandle": private_handle,
                        "volumeAttributes": {"password": "do-not-export"},
                    },
                },
                "status": {"phase": "Bound"},
            }]}),
            completed({"items": [{
                "metadata": {"name": "fast"},
                "provisioner": "csi.example.test",
                "reclaimPolicy": "Delete",
                "volumeBindingMode": "WaitForFirstConsumer",
                "parameters": {"secretName": "do-not-export-class-parameters"},
            }]}),
            completed({"items": [{
                "metadata": {"name": "attachment"},
                "spec": {
                    "attacher": "csi.example.test",
                    "nodeName": "worker-a",
                    "source": {"persistentVolumeName": "pv-data"},
                },
                "status": {
                    "attached": True,
                    "attachError": {"message": private_error},
                    "attachmentMetadata": {"credential": private_error},
                },
            }]}),
            completed({"items": [{
                "metadata": {"name": "csi.example.test"},
                "spec": {"attachRequired": True},
            }]}),
            completed({"items": [{
                "metadata": {"name": "snapshot-content"},
                "spec": {
                    "source": {
                        "volumeHandle": private_handle,
                        "snapshotHandle": "private-snapshot-handle",
                    },
                },
            }]}),
        ]

        report = storage.collect_inventory("app")
        claim = report["claims"]["items"][0]
        self.assertEqual(claim["correlation_status"], "bound")
        self.assertEqual(claim["access_modes"], ["ReadWriteOnce"])
        self.assertEqual(claim["topology_zones"]["topology.kubernetes.io/zone"], ["zone-a"])
        self.assertEqual(claim["node_publish"]["pod_nodes"][0]["node_name"], "worker-a")
        self.assertTrue(claim["attachments"][0]["attached"])
        self.assertEqual(report["persistent_volumes"]["items"][0]["phase"], "Bound")
        self.assertTrue(report["persistent_volumes"]["items"][0]["volume_handle_present"])
        self.assertTrue(report["snapshot_metadata"]["items"][0]["ready_to_use"])
        self.assertEqual(report["backup_metadata"]["items"][0]["phase"], "Completed")
        self.assertEqual(report["recovery_metadata"]["items"][0]["phase"], "Completed")
        self.assertTrue(report["csi_drivers"]["items"][0]["attach_required"])
        self.assertIsNone(claim["metrics"]["iops_read"])
        encoded = json.dumps(report)
        for secret in (private_handle, private_error, "do-not-export-class-parameters",
                       "private-snapshot-handle", "do-not-export"):
            self.assertNotIn(secret, encoded)

    @patch.object(storage.subprocess, "run")
    def test_pending_and_mismatched_claim_states_preserve_access_modes(self, run):
        run.side_effect = [
            completed({"items": [
                {"metadata": {"name": "pending"},
                 "spec": {"accessModes": ["ReadWriteMany"]}, "status": {"phase": "Pending"}},
                {"metadata": {"name": "wrong-pv"},
                 "spec": {"accessModes": ["ReadOnlyMany"], "volumeName": "pv-other"},
                 "status": {"phase": "Bound"}},
            ]}),
            completed({"items": []}),
            completed({"items": []}),
            completed({"items": []}),
            completed({"items": []}),
            completed({"items": [{
                "metadata": {"name": "pv-other"},
                "spec": {"claimRef": {"namespace": "another", "name": "claim"}},
                "status": {"phase": "Bound"},
            }]}),
            completed({"items": []}),
            completed({"items": []}),
            completed({"items": []}),
            completed({"items": []}),
        ]

        report = storage.collect_inventory("app")
        claims = {item["name"]: item for item in report["claims"]["items"]}
        self.assertEqual(claims["pending"]["correlation_status"], "pending")
        self.assertEqual(claims["pending"]["access_modes"], ["ReadWriteMany"])
        self.assertEqual(claims["wrong-pv"]["correlation_status"], "mismatch")
        self.assertEqual(claims["wrong-pv"]["access_modes"], ["ReadOnlyMany"])

    @patch.object(storage.subprocess, "run")
    def test_optional_missing_snapshot_api_is_not_reported_as_empty_or_failed(self, run):
        run.side_effect = [
            completed({"items": []}),
            completed({"items": []}),
            completed({}, returncode=1, stderr="NotFound"),
            completed({"items": []}),
            completed({"items": []}),
            completed({"items": []}),
            completed({"items": []}),
            completed({"items": []}),
            completed({"items": []}),
            completed({}, returncode=1, stderr="no matches for kind"),
        ]

        report = storage.collect_inventory("app")
        self.assertEqual(report["snapshot_metadata"]["status"], "not_available")
        self.assertFalse(report["optional_collection_incomplete"])


if __name__ == "__main__":
    unittest.main()
