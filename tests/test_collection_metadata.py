import hashlib
import importlib.util
import json
import os
from datetime import datetime, timedelta
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("collection_metadata", ROOT / "src/collection_metadata.py")
metadata = importlib.util.module_from_spec(spec)
spec.loader.exec_module(metadata)


class CollectionMetadataTests(unittest.TestCase):
    def test_collection_manifest_tracks_current_files_sources_and_conflicts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "output"
            output.mkdir()
            (output / "old.json").write_text("old")
            oc = root / "oc"
            oc.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "args = sys.argv[1:]\n"
                "if args[:3] == ['get', 'namespace', 'kube-system']:\n"
                " print('cluster-123')\n"
                "elif args[:2] == ['version', '--client']:\n"
                " print(json.dumps({'clientVersion': {'gitVersion': 'v4.16'}}))\n"
                "elif args[:2] == ['get', 'missing/object']:\n"
                " print('NotFound', file=sys.stderr); sys.exit(1)\n"
                "elif args[:2] == ['get', 'secrets']:\n"
                " print('Forbidden: sensitive-token', file=sys.stderr); sys.exit(1)\n"
                "elif args[:2] == ['get', 'pods']:\n"
                " print('{\"items\": []}')\n"
                "else:\n"
                " print('kind: Deployment')\n"
            )
            oc.chmod(0o700)
            child = root / "child.py"
            child.write_text(
                "from pathlib import Path\n"
                "import subprocess, sys\n"
                "root = Path(sys.argv[1])\n"
                "for rel, content in [('app/apps/demo/deployments/web.yaml', 'app'), "
                "('app/resources/deployments.apps/web.yaml', 'resource'), "
                "('app/resources/capacity/run-x/inventory.json', '{}')]:\n"
                " p = root / rel; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(content)\n"
                "for args in [['get', 'deployment.apps/web', '-n', 'app', '-o', 'yaml'], "
                "['get', 'deployment.apps/web', '-n', 'app', '-o', 'yaml'], "
                "['get', 'pods', '-n', 'app', '-o', 'json'], "
                "['get', 'missing/object', '-n', 'app'], "
                "['get', 'secrets', '-n', 'app']]:\n"
                " r = subprocess.run(['oc', *args], capture_output=True, text=True)\n"
                " if args[1] == 'secrets':\n"
                "  assert 'sensitive-token' not in r.stderr\n"
            )
            with patch.dict(os.environ, {"PATH": f"{root}{os.pathsep}{os.environ['PATH']}"}):
                result = metadata.run_collection(output, [sys.executable, str(child), str(output)])
            self.assertEqual(result, 0)
            manifest_path = next((output / "_collection-metadata").glob("run-*/manifest.json"))
            raw = manifest_path.read_text()
            manifest = json.loads(raw)
            self.assertNotIn("sensitive-token", raw)
            self.assertEqual(manifest["cluster_id"], "cluster-123")
            self.assertEqual(manifest["client_version"], "v4.16")
            self.assertEqual([event["status"] for event in manifest["sources"]],
                             ["collected", "collected", "empty", "absent", "not_authorized"])
            artifacts = {item["path"]: item for item in manifest["artifacts"]}
            self.assertNotIn("old.json", artifacts)
            app_path = "app/apps/demo/deployments/web.yaml"
            self.assertEqual(artifacts[app_path]["sha256"], hashlib.sha256(b"app").hexdigest())
            self.assertEqual(artifacts[app_path]["source_event"], 1)
            self.assertEqual(artifacts["app/resources/deployments.apps/web.yaml"]["source_event"], 0)
            conflict = manifest["deduplication"]["objects"][0]
            self.assertEqual(conflict["selected"], app_path)
            self.assertTrue(conflict["conflict"])
            self.assertEqual(len(conflict["origins"]), 2)
            for freshness in (manifest["freshness"], artifacts[app_path]["freshness"]):
                self.assertEqual(
                    datetime.fromisoformat(freshness["expires_at"].replace("Z", "+00:00"))
                    - datetime.fromisoformat(freshness["observed_at"].replace("Z", "+00:00")),
                    timedelta(hours=24),
                )
            self.assertEqual(artifacts[app_path]["collected_at"],
                             manifest["sources"][1]["collection_end"])
            self.assertEqual(manifest["scope"]["other_namespaces_workloads"], "not_collected")
            self.assertEqual(manifest["scope"]["operator_evidence"], "not_configured")
            scope = metadata.collection_scope(["run-ocp.sh", "--namespaces", "app"], [])
            self.assertEqual(scope["other_namespaces_workloads"], "out_of_scope")
            self.assertTrue(any(item["status"] == "not_collected"
                                for item in scope["expected_artifacts"]))

    def test_failed_collection_still_writes_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            oc = root / "oc"
            oc.write_text("#!/bin/sh\nexit 1\n")
            oc.chmod(0o700)
            with patch.dict(os.environ, {"PATH": f"{root}{os.pathsep}{os.environ['PATH']}"}):
                status = metadata.run_collection(root / "output", [sys.executable, "-c", "exit(2)"])
            manifest = json.loads(next((root / "output").glob("_collection-metadata/run-*/manifest.json")).read_text())
            self.assertEqual(status, 2)
            self.assertEqual(manifest["collection_status"], "incomplete")
            self.assertIsNone(manifest["cluster_id"])
            self.assertEqual(manifest["cluster_id_status"], "failed")


if __name__ == "__main__":
    unittest.main()
