import hashlib
import importlib.util
import json
import os
from datetime import datetime, timedelta
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("collection_metadata", ROOT / "src/collection_metadata.py")
metadata = importlib.util.module_from_spec(spec)
spec.loader.exec_module(metadata)


class CollectionMetadataTests(unittest.TestCase):
    def test_collection_reduction_fixture_preserves_required_and_deduplicates_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            before = Path(directory) / "before"
            after = Path(directory) / "after"

            def write_fixture(root):
                files = {
                    "app/apps/demo/deployments/web.yaml":
                        "kind: Deployment\nmetadata:\n  name: web\n",
                    "app/resources/deployments.apps/web.yaml":
                        "kind: Deployment\nmetadata:\n  name: web\n",
                    "app/resources/events.events.k8s.io/old.yaml":
                        "kind: Event\nmetadata:\n  name: old\n",
                    "app/resources/events/events.yaml":
                        "kind: Event\nmetadata:\n  name: old\n",
                    "app/resources/controllerrevisions.apps/controller.yaml":
                        "kind: ControllerRevision\n",
                    "app/resources/ingresses.networking.k8s.io/legacy.yaml":
                        "kind: Ingress\n",
                    "app/resources/packagemanifests.packages.operators.coreos.com/catalog-one.yaml":
                        "kind: PackageManifest\nmetadata:\n  name: catalog-one\n",
                    "app/resources/packagemanifests.packages.operators.coreos.com/needed.yaml":
                        "kind: PackageManifest\nmetadata:\n  name: needed\n",
                    "app/resources/capacity/run-current/inventory.json":
                        '{"required_inventory": false}\n',
                    "_cluster/rbac/run-current/inventory.json":
                        '{"cluster_rbac": true}\n',
                    "worknodes/worker-1.yaml":
                        "kind: Node\nmetadata:\n  name: worker-1\n",
                    "app/resources/certificates/run-current/server.txt":
                        "subject=CN=worker-1\n",
                    "app/resources/quantum-metadata/run-current/evidence.json":
                        '{"evidence": "preserved"}\n',
                    "_collection-metadata/run-old/manifest.json":
                        '{"run_id": "old", "artifacts": []}\n',
                    "_collection-metadata/run-current/manifest.json":
                        '{"run_id": "current", "artifacts": []}\n',
                }
                for relative, content in files.items():
                    path = root / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(content, encoding="utf-8")

            write_fixture(before)
            write_fixture(after)

            deduplication_report = metadata.deduplicate_collection_artifacts(after)

            for relative in (
                "app/resources/controllerrevisions.apps",
                "app/resources/ingresses.networking.k8s.io",
                "app/resources/packagemanifests.packages.operators.coreos.com/catalog-one.yaml",
                "app/resources/capacity/run-current",
                "_cluster/rbac/run-current",
                "_collection-metadata/run-old",
            ):
                target = after / relative
                if target.is_symlink():
                    target.unlink()
                elif target.is_dir():
                    shutil.rmtree(target)
                elif target.exists():
                    target.unlink()

            required = (
                "worknodes/worker-1.yaml",
                "app/resources/certificates/run-current/server.txt",
                "app/resources/quantum-metadata/run-current/evidence.json",
                "app/apps/demo/deployments/web.yaml",
                "_collection-metadata/run-current/manifest.json",
            )
            report = metadata.measure_collection_reduction(before, after, required)

            self.assertTrue(report["required_preserved"])
            self.assertEqual(report["lost_required"], [])
            self.assertEqual(report["before"]["files"], 15)
            self.assertEqual(report["after"]["files"], 7)
            self.assertEqual(report["reduction"]["files"], 8)
            self.assertGreater(report["reduction"]["files"], 0)
            self.assertGreater(report["reduction"]["bytes"], 0)
            self.assertIn(
                "app/resources/deployments.apps/web.yaml",
                report["deduplicated"],
            )
            self.assertIn(
                "app/resources/events.events.k8s.io/old.yaml",
                report["deduplicated"],
            )
            self.assertIn(
                "app/resources/controllerrevisions.apps/controller.yaml",
                report["removed"],
            )
            self.assertIn(
                "app/resources/packagemanifests.packages.operators.coreos.com/catalog-one.yaml",
                report["removed"],
            )
            self.assertIn(
                "_collection-metadata/run-old/manifest.json",
                report["removed"],
            )
            for category in (
                "duplicate_events",
                "excluded_scope",
                "package_catalog",
                "specialized_inventory",
                "cluster_inventory",
                "collection_metadata",
            ):
                self.assertIn(category, report["categories"])
            self.assertTrue(deduplication_report["removed_events"])
            self.assertFalse(
                (after / "app/resources/deployments.apps/web.yaml").exists()
            )

    def test_deduplicates_identical_app_resource_and_preserves_conflicts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            identical_app = root / "app/apps/demo/deployments/web.yaml"
            identical_resource = root / "app/resources/deployments.apps/web.yaml"
            identical_app.parent.mkdir(parents=True)
            identical_resource.parent.mkdir(parents=True)
            identical_app.write_text("kind: Deployment\nmetadata:\n  name: web\n")
            identical_resource.write_text("kind: Deployment\nmetadata:\n  name: web\n")

            distinct_app = root / "app/apps/demo/services/api.yaml"
            distinct_resource = root / "app/resources/services/api.yaml"
            distinct_app.parent.mkdir(parents=True)
            distinct_resource.parent.mkdir(parents=True)
            distinct_app.write_text("kind: Service\nmetadata:\n  name: api\nspec:\n  port: 80\n")
            distinct_resource.write_text("kind: Service\nmetadata:\n  name: api\nspec:\n  port: 81\n")

            legacy_events = root / "app/resources/events.events.k8s.io"
            legacy_events.mkdir(parents=True)
            (legacy_events / "sample.yaml").write_text("kind: Event\n")

            report = metadata.deduplicate_collection_artifacts(root)

            self.assertTrue(identical_app.exists())
            self.assertFalse(identical_resource.exists())
            self.assertTrue(distinct_app.exists())
            self.assertTrue(distinct_resource.exists())
            self.assertFalse(legacy_events.exists())
            identical = next(item for item in report["objects"]
                              if item["name"] == "web")
            self.assertFalse(identical["conflict"])
            self.assertIn(str(identical_resource.relative_to(root)),
                          identical["removed"])
            self.assertIn("app/resources/events.events.k8s.io", report["removed_events"][0])

    def test_artifact_retention_keeps_only_vigent_manifest_and_current_run_data(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old_manifest = root / "_collection-metadata/run-old"
            old_manifest.mkdir(parents=True)
            (old_manifest / "manifest.json").write_text(
                json.dumps({"run_id": "old", "artifacts": []})
            )

            current_manifest = root / "_collection-metadata/run-current"
            current_manifest.mkdir(parents=True)
            current_run = root / "app/resources/capacity/run-current"
            current_run.mkdir(parents=True)
            (current_run / "inventory.json").write_text("{}")
            manifest_path = current_manifest / "manifest.json"
            manifest_path.write_text(json.dumps({
                "run_id": "current",
                "artifacts": [{"path": "app/resources/capacity/run-current/inventory.json"}],
            }))

            result = metadata.apply_artifact_retention(
                root,
                manifest_path,
                now=datetime(2026, 12, 20, tzinfo=metadata.timezone.utc),
                hours=24,
            )

            self.assertFalse(old_manifest.exists())
            self.assertTrue(manifest_path.exists())
            self.assertTrue((current_run / "inventory.json").exists())
            self.assertIn("_collection-metadata/run-old", result["deleted"])

    def test_artifact_retention_removes_expired_snapshots_but_preserves_provenance(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest_dir = root / "_collection-metadata/run-current"
            manifest_dir.mkdir(parents=True)
            expired = root / "app/resources/storage/run-old"
            expired.mkdir(parents=True)
            (expired / "inventory.json").write_text("{}")
            old_timestamp = datetime(2026, 12, 18, tzinfo=metadata.timezone.utc).timestamp()
            os.utime(expired, (old_timestamp, old_timestamp))

            current = root / "app/resources/storage/run-current"
            current.mkdir(parents=True)
            (current / "inventory.json").write_text("{}")
            manifest_path = manifest_dir / "manifest.json"
            manifest = {
                "run_id": "current",
                "sources": [
                    {"status": "collected", "collection_end": "2026-12-20T00:00:00Z"}
                ],
                "artifacts": [{"path": "app/resources/storage/run-current/inventory.json",
                               "collection_status": "collected", "source_event": 0}],
            }
            manifest_path.write_text(json.dumps(manifest))

            result = metadata.apply_artifact_retention(
                root,
                manifest_path,
                now=datetime(2026, 12, 20, 12, tzinfo=metadata.timezone.utc),
                hours=24,
            )

            self.assertFalse(expired.exists())
            self.assertTrue(current.exists())
            preserved = json.loads(manifest_path.read_text())
            self.assertEqual(preserved["sources"][0]["status"], "collected")
            self.assertEqual(preserved["artifacts"][0]["collection_status"], "collected")
            self.assertIn("app/resources/storage/run-old", result["deleted"])

    def test_artifact_retention_rejects_invalid_hours(self):
        with patch.dict(os.environ, {"HARVESTER_RETENTION_HOURS": "0"}):
            with self.assertRaisesRegex(RuntimeError, "positive integer"):
                metadata.retention_hours()

    def test_namespace_resource_scope_excludes_unconfirmed_kinds(self):
        source = (ROOT / "collectors/oc_collect_namespace.sh").read_text()
        excluded = (
            "controllerrevisions.apps",
            "ingresses.networking.k8s.io",
            "buildconfigs.build.openshift.io",
            "builds.build.openshift.io",
            "imagestreams.image.openshift.io",
            "imagestreamtags.image.openshift.io",
            "imagetags.image.openshift.io",
            "roles.authorization.openshift.io",
            "rolebindings.authorization.openshift.io",
            "events.events.k8s.io",
        )
        for kind in excluded:
            self.assertNotIn(kind, source)
        self.assertIn("rolebindings.rbac.authorization.k8s.io", source)
        self.assertIn("events", source)

    def test_collection_status_is_derived_from_exit_sources_and_scope(self):
        normal_scope = {"expected_artifacts": []}
        normal_events = [
            {"command": "oc get", "status": "collected"},
            {"command": "oc get", "status": "empty"},
            {"command": "oc api-resources", "status": "not_available"},
        ]
        self.assertEqual(
            metadata.classify_collection_status(0, normal_events, normal_scope),
            ("collected", []),
        )
        self.assertEqual(
            metadata.classify_collection_status(
                0,
                [{"command": "oc get", "status": "not_authorized"}],
                normal_scope,
            )[0],
            "incomplete",
        )
        self.assertEqual(
            metadata.classify_collection_status(
                1,
                [{"command": "oc get", "status": "collected"}],
                normal_scope,
            )[0],
            "failed",
        )
        missing_scope = {
            "expected_artifacts": [
                {"namespace": "app", "resource": "capacity", "status": "not_collected"},
            ],
        }
        status, reasons = metadata.classify_collection_status(0, normal_events, missing_scope)
        self.assertEqual(status, "incomplete")
        self.assertIn("missing_expected_artifacts", reasons)
        tls_scope = {"expected_artifacts": [], "tls_probe_failed": True}
        status, reasons = metadata.classify_collection_status(0, normal_events, tls_scope)
        self.assertEqual(status, "incomplete")
        self.assertIn("tls_probe_failed", reasons)

    def test_unverified_tls_handshake_is_not_a_probe_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            evidence_path = root / "app/resources/quantum-metadata/run-current/evidence.json"
            evidence_path.parent.mkdir(parents=True)
            evidence_path.write_text(json.dumps({
                "tls_probe_summary": {
                    "status": "completed", "verified": 0, "unverified": 1, "failed": 0,
                },
            }), encoding="utf-8")
            artifacts = [{"path": str(evidence_path.relative_to(root))}]

            self.assertFalse(metadata.tls_probe_failed(root, artifacts))

            evidence_path.write_text(json.dumps({
                "tls_probe_summary": {
                    "status": "incomplete", "verified": 0, "unverified": 0, "failed": 1,
                },
            }), encoding="utf-8")
            self.assertTrue(metadata.tls_probe_failed(root, artifacts))

    def test_unavailable_previous_logs_remain_explicit_and_incomplete(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            oc = root / "oc"
            oc.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "args = sys.argv[1:]\n"
                "if args and args[0] == 'logs':\n"
                " print('Error from server (BadRequest): previous terminated container "
                "\"web\" in pod \"web-0\" not found', file=sys.stderr)\n"
                " sys.exit(1)\n"
                "print('cluster-123')\n"
            )
            oc.chmod(0o700)
            with patch.dict(os.environ, {"PATH": f"{root}{os.pathsep}{os.environ['PATH']}"}):
                result = metadata.run_collection(
                    root / "output",
                    [sys.executable, "-c",
                     "import subprocess; subprocess.run(['oc', 'logs', 'web-0', "
                     "'-n', 'app', '-c', 'web', '--previous'], capture_output=True)"],
                )
            manifest = json.loads(next(
                (root / "output").glob("_collection-metadata/run-*/manifest.json")
            ).read_text())
            self.assertEqual(result, 0)
            self.assertEqual(manifest["sources"][0]["status"], "not_available")
            self.assertEqual(manifest["collection_status"], "incomplete")

    def test_missing_current_logs_are_not_mislabeled_as_previous(self):
        result = subprocess.CompletedProcess(
            [], 1, b"", b'previous terminated container "web" in pod "web-0" not found'
        )
        self.assertEqual(metadata.source_status(result), "failed")
        denied = subprocess.CompletedProcess(
            [], 1, b"", b"Forbidden: previous terminated container web in pod web-0 not found"
        )
        self.assertEqual(metadata.source_status(denied, previous_logs=True), "not_authorized")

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
                "import os, subprocess, sys\n"
                "root = Path(sys.argv[1])\n"
                "for rel, content in [('app/apps/demo/deployments/web.yaml', 'app'), "
                "('app/resources/deployments.apps/web.yaml', 'resource'), "
                "('app/resources/packagemanifests.packages.operators.coreos.com/pkg.yaml', 'package'), "
                "('app/resources/rolebindings.rbac.authorization.k8s.io/system_foo.yaml', 'binding'), "
                "('app/resources/capacity/run-x/inventory.json', '{}')]:\n"
                " p = root / rel; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(content)\n"
                "for args, rel in ["
                "(['get', 'deployment.apps/web', '-n', 'app', '-o', 'yaml'], 'app/resources/deployments.apps/web.yaml'), "
                "(['get', 'deployment.apps/web', '-n', 'app', '-o', 'yaml'], 'app/apps/demo/deployments/web.yaml'), "
                "(['get', 'packagemanifest.packages.operators.coreos.com/pkg', '-n', 'app', '-o', 'yaml'], 'app/resources/packagemanifests.packages.operators.coreos.com/pkg.yaml'), "
                "(['get', 'rolebinding.rbac.authorization.k8s.io/system:foo', '-n', 'app', '-o', 'yaml'], 'app/resources/rolebindings.rbac.authorization.k8s.io/system_foo.yaml'), "
                "(['get', 'pods', '-n', 'app', '-o', 'json'], None), "
                "(['get', 'missing/object', '-n', 'app'], None), "
                "(['get', 'secrets', '-n', 'app'], None)]:\n"
                " env = os.environ.copy()\n"
                " if rel: env['HARVESTER_ARTIFACT_PATH'] = str(root / rel)\n"
                " r = subprocess.run(['oc', *args], capture_output=True, text=True, env=env)\n"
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
                             ["collected", "collected", "collected", "collected",
                              "empty", "absent", "not_authorized"])
            artifacts = {item["path"]: item for item in manifest["artifacts"]}
            self.assertEqual(
                metadata.producer("app/resources/storage/run-x/inventory.json"),
                "src/storage_inventory.py",
            )
            self.assertNotIn("old.json", artifacts)
            app_path = "app/apps/demo/deployments/web.yaml"
            self.assertEqual(artifacts[app_path]["sha256"], hashlib.sha256(b"app").hexdigest())
            self.assertEqual(artifacts[app_path]["source_event"], 1)
            self.assertEqual(artifacts["app/resources/deployments.apps/web.yaml"]["source_event"], 0)
            self.assertEqual(
                artifacts["app/resources/packagemanifests.packages.operators.coreos.com/pkg.yaml"]["source_event"], 2
            )
            self.assertEqual(
                artifacts["app/resources/rolebindings.rbac.authorization.k8s.io/system_foo.yaml"]["source_event"], 3
            )
            self.assertEqual(manifest["sources"][3]["resource"],
                             "rolebinding.rbac.authorization.k8s.io/system:foo")
            self.assertEqual(artifacts["app/resources/capacity/run-x/inventory.json"]["collection_status"],
                             "unknown")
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
                status = metadata.run_collection(root / "output", [sys.executable, "-c", "exit(1)"])
            manifest = json.loads(next((root / "output").glob("_collection-metadata/run-*/manifest.json")).read_text())
            self.assertEqual(status, 1)
            self.assertEqual(manifest["collection_status"], "failed")
            self.assertIn("exit_code_failed", manifest["collection_status_reasons"])
            self.assertIsNone(manifest["cluster_id"])
            self.assertEqual(manifest["cluster_id_status"], "failed")

    def test_unknown_client_version_is_not_reported_as_collected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            oc = root / "oc"
            oc.write_text(
                "#!/bin/sh\n"
                "if [ \"$1\" = version ]; then\n"
                "  echo '{\"clientVersion\":{\"gitVersion\":\"unknown\"}}'\n"
                "else\n"
                "  echo cluster-123\n"
                "fi\n"
            )
            oc.chmod(0o700)
            with patch.dict(os.environ, {"PATH": f"{root}{os.pathsep}{os.environ['PATH']}"}):
                status = metadata.run_collection(root / "output", [sys.executable, "-c", "pass"])
            manifest = json.loads(next((root / "output").glob("_collection-metadata/run-*/manifest.json")).read_text())
            self.assertEqual(status, 0)
            self.assertIsNone(manifest["client_version"])
            self.assertEqual(manifest["client_version_status"], "not_available")

    def test_worker_collector_links_the_written_file_to_its_command(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            oc = root / "oc"
            oc.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "args = sys.argv[1:]\n"
                "if args == ['whoami']:\n"
                " print('test-user')\n"
                "elif args[:2] == ['version', '--client']:\n"
                " print(json.dumps({'clientVersion': {'gitVersion': 'v4.16'}}))\n"
                "elif args[:3] == ['get', 'namespace', 'kube-system']:\n"
                " print('cluster-123')\n"
                "elif args[:2] == ['get', 'nodes']:\n"
                " print('worker-1')\n"
                "elif args[:3] == ['get', 'node', 'worker-1']:\n"
                " print('apiVersion: v1\\nkind: Node')\n"
                "else:\n"
                " sys.exit(1)\n"
            )
            oc.chmod(0o700)
            output = root / "output"
            result = subprocess.run(
                ["bash", str(ROOT / "collectors/oc_collect_worknodes.sh"), "-o", str(output)],
                env={**os.environ, "PATH": f"{root}{os.pathsep}{os.environ['PATH']}"},
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            manifest = json.loads(next(output.glob("_collection-metadata/run-*/manifest.json")).read_text())
            artifact = next(item for item in manifest["artifacts"] if item["path"] == "worknodes/worker-1.yaml")
            source = manifest["sources"][artifact["source_event"]]
            self.assertEqual(source["artifact_path"], artifact["path"])
            self.assertEqual(source["resource"], "node")
            self.assertEqual(source["name"], "worker-1")
            self.assertEqual(artifact["collection_status"], "collected")

    def test_namespace_collectors_link_each_written_artifact_to_its_command(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            oc = root / "oc"
            oc.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "a = sys.argv[1:]\n"
                "if a[:2] == ['version', '--client']:\n"
                " print(json.dumps({'clientVersion': {'gitVersion': 'v4.16'}}))\n"
                "elif a[:2] == ['get', 'clusterserviceversions.operators.coreos.com']:\n"
                " print(json.dumps({'items':[{'metadata':{'name':'pkg.v1.0.0'}}]}))\n"
                "elif a[:2] == ['get', 'subscriptions.operators.coreos.com']:\n"
                " print(json.dumps({'items':[]}))\n"
                "elif a[:3] == ['get', 'namespace', 'kube-system']:\n"
                " print('cluster-123')\n"
                "elif a[:2] == ['get', 'pods']:\n"
                " print('pod-a')\n"
                "elif a[0] == 'logs':\n"
                " print('log line')\n"
                "elif a[0] == 'get' and a[-1] == 'name':\n"
                " print('packagemanifest.packages.operators.coreos.com/pkg' "
                "if a[1].startswith('packagemanifests') else 'deployment.apps/web')\n"
                "elif a[0] == 'get' and a[-1].startswith('jsonpath='):\n"
                " print('demo')\n"
                "elif a[0] == 'get' and a[-1] == 'yaml':\n"
                " print('apiVersion: v1\\nkind: Test')\n"
                "else:\n"
                " sys.exit(1)\n"
            )
            oc.chmod(0o700)
            source = (ROOT / "collectors/oc_collect_namespace.sh").read_text()
            self.assertTrue(source.rstrip().endswith('main "$@"'))
            harness = root / "collector.sh"
            harness.write_text(
                source.rsplit('main "$@"', 1)[0]
                + '\noutput="$1"\n'
                + 'get_additional_resource_kinds() { printf "%s\\n" '
                + '"packagemanifests.packages.operators.coreos.com" "deployments.apps"; }\n'
                + 'mkdir -p "$output/app"\n'
                + 'collect_additional_namespace_resources app "$output/app"\n'
                + 'collect_resource_kind_items app "$output/app" deployment\n'
                + 'collect_pod_logs_grouped_by_app app "$output/app" 10\n'
            )
            output = root / "output"
            with patch.dict(os.environ, {
                "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                "COLLECTION_PROGRESS_START": "0", "COLLECTION_PROGRESS_END": "100",
                "HARVESTER_SETTINGS_CAPTURED": "1",
                "HARVESTER_ANONYMIZE_APPLICATION_LOGS": "false",
                "ENABLE_LOG_ANONYMIZATION": "false",
            }):
                result = metadata.run_collection(output, ["bash", str(harness), str(output)])
            self.assertEqual(result, 0)
            manifest = json.loads(next(output.glob("_collection-metadata/run-*/manifest.json")).read_text())
            expected = {
                "app/resources/packagemanifests.packages.operators.coreos.com/pkg.yaml",
                "app/apps/demo/deployments/web.yaml",
                "app/apps/demo/pod-logs/pod-a.log",
            }
            artifacts = {item["path"]: item for item in manifest["artifacts"]}
            self.assertEqual(set(artifacts), expected)
            for path, artifact in artifacts.items():
                source_event = manifest["sources"][artifact["source_event"]]
                self.assertEqual(source_event["artifact_path"], path)
                self.assertEqual(artifact["collection_status"], "collected")
            duplicate = next(
                item for item in manifest["deduplication"]["objects"]
                if item["name"] == "web"
            )
            self.assertFalse(duplicate["conflict"])
            self.assertIn(
                "app/resources/deployments.apps/web.yaml",
                duplicate["removed"],
            )


if __name__ == "__main__":
    unittest.main()
