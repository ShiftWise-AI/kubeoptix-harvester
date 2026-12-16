import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "network_isolation", ROOT / "src/network_isolation.py"
)
network = importlib.util.module_from_spec(spec)
spec.loader.exec_module(network)


class NetworkIsolationTests(unittest.TestCase):
    def setUp(self):
        self.policy = {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "restrict", "namespace": "app", "uid": "policy-1"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "web"}},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [
                    {"from": [{
                        "namespaceSelector": {"matchExpressions": [{
                            "key": "team", "operator": "In", "values": ["blue"],
                        }]},
                        "podSelector": {"matchLabels": {"role": "client"}},
                    }], "ports": [{"protocol": "TCP", "port": 443}]},
                    {"from": [{"ipBlock": {
                        "cidr": "10.0.0.0/8", "except": ["10.1.0.0/16"],
                    }}]},
                ],
                "egress": [
                    {"to": [{"ipBlock": {"cidr": "192.0.2.0/24"}}],
                     "ports": [{"protocol": "UDP", "port": 53, "endPort": 54}]},
                    {"ports": [{"protocol": "SCTP", "port": "service"}]},
                ],
            },
        }
        self.deny = {
            "kind": "NetworkPolicy",
            "metadata": {"name": "default-deny", "namespace": "app"},
            "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]},
        }
        self.admin = {
            "kind": "AdminNetworkPolicy",
            "metadata": {"name": "admin"},
            "spec": {"priority": 1, "subject": {"namespaces": {}}, "ingress": [
                {"name": "rule", "action": "Deny", "from": [{"namespaces": {}}]},
            ]},
        }
        self.resources = {
            network.NAMESPACED_POLICIES[0]: [self.policy, self.deny],
            network.CLUSTER_POLICIES[0]: [self.admin],
            network.CNI_RESOURCE: [{
                "metadata": {"name": "cluster"},
                "spec": {"networkType": "OVNKubernetes"},
                "status": {"networkType": "OVNKubernetes"},
            }],
            "namespaces": [
                {"metadata": {"name": "app", "labels": {"team": "blue"}}},
                {"metadata": {"name": "other", "labels": {"team": "red"}}},
            ],
            "pods": [{
                "metadata": {"name": "web", "namespace": "app", "labels": {"app": "web"}},
                "spec": {"hostNetwork": False},
                "status": {"podIP": "10.128.0.2"},
            }],
        }
        self.discovered = {
            network.CLUSTER_POLICIES[0], network.CNI_RESOURCE,
            network.NAMESPACED_POLICIES[1],
        }
        self.denied = set()
        self.discovery_failure = False

    def oc(self, args, **kwargs):
        if args[1] == "api-resources":
            return subprocess.CompletedProcess(args, int(self.discovery_failure),
                                               "\n".join(sorted(self.discovered)), "discovery failed")
        resource = args[2]
        if resource in self.denied:
            return subprocess.CompletedProcess(args, 1, "", "Forbidden")
        return subprocess.CompletedProcess(
            args, 0, json.dumps({"items": self.resources.get(resource, [])}), ""
        )

    @patch.object(network.subprocess, "run")
    def test_preserves_policies_and_selector_evidence_in_separate_scopes(self, run):
        run.side_effect = self.oc
        report, cluster, incomplete = network.collect_inventory("app", "123")

        self.assertFalse(incomplete)
        policies = report["policies"][network.NAMESPACED_POLICIES[0]]
        self.assertEqual(policies["items"], [self.policy, self.deny])
        self.assertEqual(policies["collection_status"], "collected")
        self.assertEqual(cluster["policies"][network.CLUSTER_POLICIES[0]]["items"], [self.admin])
        self.assertNotIn(network.CLUSTER_POLICIES[0], report["policies"])
        self.assertEqual(cluster["namespaces"]["items"][0]["metadata"]["labels"], {"team": "blue"})
        self.assertEqual(report["pods"]["items"][0]["metadata"]["labels"], {"app": "web"})
        self.assertEqual(cluster["network_configuration"]["items"][0]["status"]["networkType"],
                         "OVNKubernetes")
        self.assertEqual(report["effective_flow"]["status"], "not_collected")
        self.assertEqual(report["cluster_inventory"],
                         "_cluster/network-isolation/run-123/inventory.json")
        calls = [call.args[0] for call in run.call_args_list]
        self.assertIn(["oc", "get", network.CLUSTER_POLICIES[0], "-o", "json"], calls)
        self.assertIn(["oc", "get", network.NAMESPACED_POLICIES[0], "-n", "app", "-o", "json"],
                      calls)

    @patch.object(network.subprocess, "run")
    def test_empty_denied_and_unavailable_are_distinct(self, run):
        self.resources[network.NAMESPACED_POLICIES[0]] = []
        self.denied.add(network.NAMESPACED_POLICIES[1])
        run.side_effect = self.oc
        report, cluster, incomplete = network.collect_inventory("app", "123")

        self.assertTrue(incomplete)
        self.assertEqual(report["policies"][network.NAMESPACED_POLICIES[0]]["status"],
                         "not_configured")
        self.assertEqual(report["policies"][network.NAMESPACED_POLICIES[0]]["items"], [])
        self.assertEqual(report["policies"][network.NAMESPACED_POLICIES[0]]["collection_status"],
                         "empty")
        self.assertEqual(report["policies"][network.NAMESPACED_POLICIES[1]]["status"], "error")
        self.assertEqual(report["policies"][network.NAMESPACED_POLICIES[1]]["collection_status"],
                         "not_authorized")
        self.assertIsNone(report["policies"][network.NAMESPACED_POLICIES[1]]["items"])
        self.assertIn("Forbidden", report["policies"][network.NAMESPACED_POLICIES[1]]["error"])
        self.assertEqual(cluster["policies"][network.CLUSTER_POLICIES[1]]["status"],
                         "not_available")
        self.assertEqual(cluster["policies"][network.CLUSTER_POLICIES[1]]["collection_status"],
                         "not_available")

    @patch.object(network.subprocess, "run")
    def test_oc_error_does_not_expose_server_message(self, run):
        run.return_value = subprocess.CompletedProcess([], 1, "", "Forbidden: secret-token")
        source = network.read_list("pods", "app")
        self.assertEqual(source["collection_status"], "not_authorized")
        self.assertNotIn("secret-token", json.dumps(source))

        run.return_value = subprocess.CompletedProcess([], 1, "", "other secret-token")
        source = network.read_list("pods", "app")
        self.assertEqual(source["collection_status"], "failed")
        self.assertNotIn("secret-token", json.dumps(source))

    @patch.object(network.subprocess, "run")
    def test_discovery_failure_and_invalid_list_do_not_report_absence(self, run):
        self.discovery_failure = True
        self.resources[network.NAMESPACED_POLICIES[0]] = [None]
        run.side_effect = self.oc
        report, cluster, incomplete = network.collect_inventory("app", "123")

        self.assertTrue(incomplete)
        self.assertEqual(report["policies"][network.NAMESPACED_POLICIES[0]]["status"], "error")
        self.assertEqual(cluster["policies"][network.CLUSTER_POLICIES[0]]["status"],
                         "not_collected")
        self.assertEqual(cluster["policies"][network.CLUSTER_POLICIES[0]]["collection_status"],
                         "not_collected")
        self.assertEqual(cluster["api_discovery"]["status"], "error")

    @patch.object(network.subprocess, "run")
    def test_cluster_policy_and_namespace_read_failures_are_reported(self, run):
        self.denied.update({network.CLUSTER_POLICIES[0], "namespaces"})
        run.side_effect = self.oc
        _, cluster, incomplete = network.collect_inventory("app", "123")

        self.assertTrue(incomplete)
        self.assertEqual(cluster["policies"][network.CLUSTER_POLICIES[0]]["status"], "error")
        self.assertEqual(cluster["namespaces"]["status"], "error")
        self.assertIsNone(cluster["namespaces"]["items"])

    @patch.object(network.subprocess, "run")
    def test_incomplete_run_persists_both_artifacts_and_returns_two(self, run):
        self.denied.add(network.NAMESPACED_POLICIES[0])
        run.side_effect = self.oc
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(sys, "argv", ["network_isolation.py", "-n", "app", "-o", directory]):
                self.assertEqual(network.main(), 2)
            report_path, = Path(directory).glob("app/resources/network-isolation/run-*/inventory.json")
            report = json.loads(report_path.read_text())
            cluster = json.loads((Path(directory) / report["cluster_inventory"]).read_text())
            self.assertEqual(report["run_id"], cluster["run_id"])
            self.assertEqual(report["policies"][network.NAMESPACED_POLICIES[0]]["status"], "error")


if __name__ == "__main__":
    unittest.main()
