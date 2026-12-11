import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class NamespaceListingTests(unittest.TestCase):
    def list_namespaces(self, names):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory)
            (fixture / "namespaces.json").write_text(json.dumps({
                "items": [{"metadata": {"name": name}} for name in names],
            }))
            oc = fixture / "oc"
            oc.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'case "$*" in\n'
                "  whoami) exit 0 ;;\n"
                '  "get namespaces -o json") cat "$NAMESPACE_FIXTURE/namespaces.json" ;;\n'
                '  *) echo "Unexpected oc arguments: $*" >&2; exit 1 ;;\n'
                "esac\n"
            )
            oc.chmod(0o700)
            result = subprocess.run(
                ["bash", str(ROOT / "collectors/oc_collect_namespaces.sh")],
                env={
                    **os.environ,
                    "PATH": f"{fixture}{os.pathsep}{os.environ['PATH']}",
                    "NAMESPACE_FIXTURE": str(fixture),
                },
                capture_output=True,
                text=True,
                check=True,
            )
        return json.loads(result.stdout)

    def test_filters_reserved_prefixes_and_default_only(self):
        payload = self.list_namespaces([
            "default", "openshift-monitoring", "app-a", "kube-system",
            "gitops", "openshift-gitops", "rhbk", "openshift-rhbk",
            "kube-public", "kube-node-lease", "openshift-", "kube-",
            "default-app", "my-openshift-app", "my-kube-app",
            "openshift", "hostpath-provisioner", "hostpath-provisioner-app",
            "kube",
        ])
        expected = [
            "app-a", "gitops", "rhbk", "default-app",
            "my-openshift-app", "my-kube-app", "hostpath-provisioner-app",
            "kube",
        ]
        self.assertEqual(payload, {
            "status": "ok", "count": len(expected), "namespaces": expected,
        })

    def test_all_namespaces_filtered(self):
        self.assertEqual(
            self.list_namespaces([
                "default", "openshift", "openshift-monitoring",
                "kube-system", "hostpath-provisioner",
            ]),
            {"status": "ok", "count": 0, "namespaces": []},
        )

    def test_empty_cluster(self):
        self.assertEqual(
            self.list_namespaces([]),
            {"status": "ok", "count": 0, "namespaces": []},
        )
