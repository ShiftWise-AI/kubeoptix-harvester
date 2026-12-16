import json
import io
from contextlib import redirect_stderr
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import network_isolation
import rbac_inventory


class RbacInventoryTests(unittest.TestCase):
    def setUp(self):
        self.denied = set()
        self.calls = []
        self.resources = {
            "namespaces": [
                {"metadata": {"name": "app"}}, {"metadata": {"name": "kube-system"}},
            ],
            "serviceaccounts": [
                {"metadata": {"name": "worker", "namespace": "kube-system",
                              "annotations": {"secret": "credential-value"}},
                 "automountServiceAccountToken": False, "secrets": [{"name": "token-value"}]},
                {"metadata": {"name": "default", "namespace": "app"}},
            ],
            "roles.rbac.authorization.k8s.io": [
                {"metadata": {"name": "reader", "namespace": "app"},
                 "rules": [{"apiGroups": [""], "resources": ["secrets"],
                            "resourceNames": ["specific"], "verbs": ["get"]}]},
                {"metadata": {"name": "reader", "namespace": "kube-system"},
                 "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]},
            ],
            "clusterroles.rbac.authorization.k8s.io": [
                {"metadata": {"name": "reader"},
                 "rules": [{"apiGroups": ["apps"], "resources": ["deployments"],
                            "verbs": ["list"]},
                           {"nonResourceURLs": ["/healthz"], "verbs": ["get"]}]},
            ],
            "rolebindings.rbac.authorization.k8s.io": [
                {"metadata": {"name": "local", "namespace": "app"},
                 "roleRef": {"apiGroup": rbac_inventory.RBAC_GROUP, "kind": "Role",
                             "name": "reader"},
                 "subjects": [{"kind": "User", "name": "alice"},
                              {"kind": "Group", "name": "developers"},
                              {"kind": "ServiceAccount", "name": "worker",
                               "namespace": "kube-system"},
                              {"kind": "ServiceAccount", "name": "default"}]},
                {"metadata": {"name": "cluster-role", "namespace": "kube-system"},
                 "roleRef": {"apiGroup": rbac_inventory.RBAC_GROUP, "kind": "ClusterRole",
                             "name": "reader"},
                 "subjects": [{"kind": "ServiceAccount", "name": "deleted",
                               "namespace": "app"}]},
                {"metadata": {"name": "wildcard", "namespace": "kube-system"},
                 "roleRef": {"apiGroup": rbac_inventory.RBAC_GROUP, "kind": "Role",
                             "name": "reader"},
                 "subjects": [{"kind": "Group", "name": "operators"}]},
            ],
            "clusterrolebindings.rbac.authorization.k8s.io": [
                {"metadata": {"name": "global"},
                 "roleRef": {"apiGroup": rbac_inventory.RBAC_GROUP, "kind": "ClusterRole",
                             "name": "reader"},
                 "subjects": [{"kind": "Group", "name": "system:serviceaccounts"}]},
            ],
        }

    def oc(self, args, **kwargs):
        self.calls.append(args)
        resource = args[2]
        if resource in self.denied:
            return subprocess.CompletedProcess(args, 1, "", "Forbidden")
        return subprocess.CompletedProcess(args, 0, json.dumps({"items": self.resources[resource]}), "")

    @patch.object(network_isolation.subprocess, "run")
    def test_cluster_coverage_resolution_scope_and_safe_output(self, run):
        run.side_effect = self.oc
        inventory, incomplete = rbac_inventory.collect_inventory("run")
        self.assertFalse(incomplete)
        for resource in ("roles.rbac.authorization.k8s.io", "rolebindings.rbac.authorization.k8s.io",
                         "serviceaccounts"):
            self.assertIn(["oc", "get", resource, "--all-namespaces", "-o", "json"], self.calls)
        local, cluster_role, wildcard = inventory["role_bindings"]["items"]
        rule = local["resolution"]["role"]["rules"][0]
        self.assertEqual(rule, {"apiGroups": [""], "resources": ["secrets"],
                                "resourceNames": ["specific"], "verbs": ["get"]})
        self.assertEqual(local["scope"], {"kind": "namespace", "namespace": "app"})
        self.assertEqual([s["kind"] for s in local["subjects"]],
                         ["User", "Group", "ServiceAccount", "ServiceAccount"])
        self.assertEqual(local["subjects"][2]["resolved_namespace"], "kube-system")
        self.assertEqual(local["subjects"][2]["account_status"], "observed")
        self.assertEqual(local["subjects"][3]["resolved_namespace"], "app")
        self.assertEqual(cluster_role["subjects"][0]["account_status"], "not_found")
        self.assertEqual(cluster_role["resolution"]["role"]["rules"][0]["resources"], ["deployments"])
        global_binding = inventory["cluster_role_bindings"]["items"][0]
        self.assertEqual(global_binding["scope"]["kind"], "cluster")
        self.assertEqual(global_binding["resolution"]["role"]["rules"][1]["nonResourceURLs"], ["/healthz"])
        self.assertEqual(wildcard["resolution"]["role"]["rules"][0],
                         {"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]})
        accounts = inventory["service_accounts"]["items"]
        self.assertIs(accounts[0]["automountServiceAccountToken"], False)
        self.assertIsNone(accounts[1]["automountServiceAccountToken"])
        output = json.dumps(inventory)
        self.assertNotIn("credential-value", output)
        self.assertNotIn("token-value", output)
        self.assertTrue(all(call[2] != "secrets" for call in self.calls))

    @patch.object(network_isolation.subprocess, "run")
    def test_missing_roles_are_reported_without_failing_complete_collection(self, run):
        run.side_effect = self.oc
        self.resources["rolebindings.rbac.authorization.k8s.io"][0]["roleRef"]["name"] = "deleted-role"
        self.resources["clusterrolebindings.rbac.authorization.k8s.io"][0]["roleRef"]["name"] = \
            "deleted-cluster-role"
        with tempfile.TemporaryDirectory() as directory:
            errors = io.StringIO()
            with patch.object(sys, "argv", ["rbac_inventory.py", "-o", directory]), \
                    redirect_stderr(errors):
                self.assertEqual(rbac_inventory.main(), 0)
            path, = Path(directory).glob("_cluster/rbac/run-*/inventory.json")
            inventory = json.loads(path.read_text())
        self.assertEqual(inventory["status"], "collected")
        for binding in (inventory["role_bindings"]["items"][0],
                        inventory["cluster_role_bindings"]["items"][0]):
            self.assertEqual(binding["resolution"], {"status": "not_found", "role": None})
        self.assertIn("2", errors.getvalue())
        self.assertIn("not found", errors.getvalue())

    @patch.object(network_isolation.subprocess, "run")
    def test_missing_role_and_denied_sources_are_incomplete_and_persisted(self, run):
        run.side_effect = self.oc
        self.resources["rolebindings.rbac.authorization.k8s.io"][0]["roleRef"]["name"] = "missing"
        self.denied.add("clusterroles.rbac.authorization.k8s.io")
        self.denied.add("serviceaccounts")
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(sys, "argv", ["rbac_inventory.py", "-o", directory]):
                self.assertEqual(rbac_inventory.main(), 2)
            path, = Path(directory).glob("_cluster/rbac/run-*/inventory.json")
            inventory = json.loads(path.read_text())
        self.assertEqual(inventory["status"], "incomplete")
        self.assertEqual(inventory["role_bindings"]["items"][0]["resolution"]["status"], "not_found")
        self.assertEqual(inventory["role_bindings"]["items"][1]["resolution"]["status"], "source_error")
        self.assertEqual(inventory["cluster_role_bindings"]["items"][0]["resolution"]["status"],
                         "source_error")
        self.assertEqual(inventory["role_bindings"]["items"][0]["subjects"][2]["account_status"],
                         "source_error")
        self.assertIsNone(inventory["cluster_roles"]["items"])

    @patch.object(network_isolation.subprocess, "run")
    def test_invalid_reference_is_not_treated_as_a_missing_role(self, run):
        run.side_effect = self.oc
        self.resources["clusterrolebindings.rbac.authorization.k8s.io"][0]["roleRef"]["kind"] = "Role"
        inventory, incomplete = rbac_inventory.collect_inventory("run")
        self.assertTrue(incomplete)
        self.assertEqual(inventory["cluster_role_bindings"]["items"][0]["resolution"]["status"],
                         "invalid_reference")


if __name__ == "__main__":
    unittest.main()
