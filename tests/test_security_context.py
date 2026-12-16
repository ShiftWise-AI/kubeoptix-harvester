import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import security_context as security
import network_isolation as network


def owner(uid):
    return [{"uid": uid, "controller": True}]


class SecurityContextTests(unittest.TestCase):
    def setUp(self):
        self.discovered = {security.SCC_RESOURCE}
        self.denied = set()
        self.discovery_failure = False
        self.resources = {
            security.SCC_RESOURCE: [{
                "apiVersion": "security.openshift.io/v1", "kind": "SecurityContextConstraints",
                "metadata": {"name": "restricted", "annotations": {"last-applied": "PRIVATE KEY"}},
                "runAsUser": {"type": "MustRunAsRange", "uidRangeMin": 1000, "uidRangeMax": 2000},
                "seLinuxContext": {"type": "MustRunAs"},
                "requiredDropCapabilities": ["ALL"],
                "allowedCapabilities": ["NET_BIND_SERVICE"], "users": [],
                "groups": ["system:serviceaccounts:app"], "volumes": ["secret", "emptyDir"],
            }],
            "serviceaccounts": [{"metadata": {"name": "web"}, "secrets": [{"name": "token"}]}],
            "pods": [{
                "metadata": {
                    "name": "web-1", "uid": "pod-1", "namespace": "app",
                    "ownerReferences": owner("rs-1"),
                    "annotations": {"openshift.io/scc": "restricted", "private": "PRIVATE KEY"},
                },
                "spec": {
                    "serviceAccountName": "web", "hostNetwork": True, "hostPID": True,
                    "hostIPC": True,
                    "securityContext": {
                        "runAsUser": 1001, "runAsGroup": 2001, "fsGroup": 3001,
                        "supplementalGroups": [4001],
                        "seLinuxOptions": {"level": "s0:c1,c2"},
                    },
                    "containers": [{
                        "name": "web", "env": [{"name": "PASSWORD", "value": "PRIVATE KEY"}],
                        "securityContext": {
                            "runAsUser": 1002, "runAsGroup": 2002, "privileged": False,
                            "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                            "capabilities": {"add": ["NET_BIND_SERVICE"], "drop": ["ALL"]},
                        },
                        "volumeMounts": [
                            {"name": "data", "mountPath": "/data"},
                            {"name": "credentials", "mountPath": "/creds", "readOnly": True},
                        ],
                    }],
                    "initContainers": [{"name": "init", "securityContext": {"runAsUser": 0}}],
                    "ephemeralContainers": [{
                        "name": "debug", "securityContext": {"capabilities": {"add": ["SYS_PTRACE"]}},
                    }],
                    "volumes": [
                        {"name": "data", "emptyDir": {}},
                        {"name": "credentials", "secret": {"secretName": "PRIVATE KEY"}},
                    ],
                },
                "status": {"containerStatuses": [{
                    "name": "web", "user": {"linux": {
                        "uid": 1002, "gid": 2002, "supplementalGroups": [3001, 4001],
                    }},
                }], "initContainerStatuses": [{"name": "init"}]},
            }],
            "deployments.apps": [{
                "kind": "Deployment", "metadata": {"name": "web", "uid": "deploy-1"},
                "spec": {"template": {"spec": {"containers": [{
                    "name": "web", "securityContext": {"capabilities": {"drop": ["ALL"]}},
                }]}}},
            }],
            "replicasets.apps": [{
                "kind": "ReplicaSet", "metadata": {
                    "name": "web-rs", "uid": "rs-1", "ownerReferences": owner("deploy-1"),
                },
                "spec": {"template": {"spec": {}}},
            }],
            "clusterroles.rbac.authorization.k8s.io": [{
                "metadata": {"name": "scc-user"},
                "rules": [{
                    "apiGroups": ["security.openshift.io"], "resources": ["securitycontextconstraints"],
                    "verbs": ["use"], "resourceNames": ["restricted"],
                }, {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}],
            }],
            "rolebindings.rbac.authorization.k8s.io": [{
                "metadata": {"name": "use-scc", "namespace": "app"},
                "roleRef": {
                    "apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "scc-user",
                },
                "subjects": [{"kind": "ServiceAccount", "name": "web", "namespace": "app"}],
            }],
        }

    def oc(self, args, **kwargs):
        if args[1] == "api-resources":
            return subprocess.CompletedProcess(args, int(self.discovery_failure),
                                               "\n".join(self.discovered), "discovery failed")
        resource = args[2]
        if resource in self.denied:
            return subprocess.CompletedProcess(args, 1, "", "Forbidden")
        return subprocess.CompletedProcess(args, 0,
                                          json.dumps({"items": self.resources.get(resource, [])}), "")

    @patch.object(network.subprocess, "run")
    def test_separates_declared_admitted_and_runtime_and_excludes_sensitive_data(self, run):
        run.side_effect = self.oc
        report, cluster, incomplete = security.collect_inventory("app", "123")
        self.assertFalse(incomplete)
        pod = report["pods"]["items"][0]
        admitted = pod["admitted_spec"]
        self.assertEqual(admitted["securityContext"]["runAsUser"], 1001)
        self.assertEqual(admitted["securityContext"]["seLinuxOptions"]["level"], "s0:c1,c2")
        self.assertTrue(all(admitted[key] for key in ("hostNetwork", "hostPID", "hostIPC")))
        container = admitted["containers"][0]
        self.assertEqual(container["securityContext"]["runAsUser"], 1002)
        self.assertEqual(container["securityContext"]["capabilities"],
                         {"add": ["NET_BIND_SERVICE"], "drop": ["ALL"]})
        self.assertFalse(container["securityContext"]["privileged"])
        self.assertFalse(container["securityContext"]["allowPrivilegeEscalation"])
        self.assertEqual([mount["readOnly"] for mount in container["volumeMounts"]], [False, True])
        self.assertEqual(admitted["containers"][1]["securityContext"]["runAsUser"], 0)
        self.assertEqual(admitted["containers"][2]["securityContext"]["capabilities"]["add"],
                         ["SYS_PTRACE"])
        self.assertEqual(pod["runtime"]["containers"][0]["identity"]["linux"],
                         {"uid": 1002, "gid": 2002, "supplementalGroups": [3001, 4001]})
        self.assertEqual(pod["runtime"]["containers"][1]["identity"]["status"], "not_available")
        self.assertEqual(pod["runtime"]["containers"][0]["capabilities"]["status"], "not_available")
        deployment = report["workloads"]["deployments.apps"]["items"][0]
        self.assertNotIn("runAsUser", deployment["declared_template"]["securityContext"])
        self.assertEqual(deployment["effective_sccs"], ["restricted"])
        self.assertEqual(deployment["admitted_pods"][0]["uid"], "pod-1")
        self.assertEqual(cluster["sccs"]["items"][0]["runAsUser"]["uidRangeMin"], 1000)
        self.assertNotIn("PRIVATE KEY", json.dumps([report, cluster]))
        for call in run.call_args_list:
            self.assertNotIn("secrets", call.args[0])

    @patch.object(network.subprocess, "run")
    def test_grants_preserve_direct_and_rbac_sources_without_claiming_denial(self, run):
        run.side_effect = self.oc
        report, cluster, _ = security.collect_inventory("app", "123")
        auth = report["service_account_authorization"]
        self.assertEqual(auth["status"], "collected")
        self.assertFalse(auth["absence_means_denied"])
        grant = auth["items"][0]["grants"][0]
        self.assertEqual(grant["scc"], "restricted")
        self.assertEqual([source["source"] for source in grant["sources"]],
                         ["scc.users_or_groups", "rbac"])
        self.assertEqual(len(cluster["roles"]["items"][0]["rules"]), 1)

        self.resources[security.SCC_RESOURCE][0]["groups"] = []
        self.resources["rolebindings.rbac.authorization.k8s.io"][0]["subjects"][0]["namespace"] = "other"
        report, _, _ = security.collect_inventory("app", "124")
        self.assertEqual(report["service_account_authorization"]["items"][0]["grants"], [])

    @patch.object(network.subprocess, "run")
    def test_roles_with_null_missing_or_empty_rules_preserve_collection_and_grants(self, run):
        for resource in ("roles.rbac.authorization.k8s.io",
                         "clusterroles.rbac.authorization.k8s.io"):
            self.resources.setdefault(resource, []).extend([
                {"metadata": {"name": "null-rules"}, "rules": None},
                {"metadata": {"name": "missing-rules"}},
                {"metadata": {"name": "empty-rules"}, "rules": []},
            ])
        run.side_effect = self.oc
        report, cluster, incomplete = security.collect_inventory("app", "123")

        self.assertFalse(incomplete)
        for source in (report["roles"], cluster["roles"]):
            self.assertEqual(source["status"], "collected")
            self.assertEqual([role["rules"] for role in source["items"][-3:]], [[], [], []])
        self.assertEqual(report["service_account_authorization"]["status"], "collected")
        grant = report["service_account_authorization"]["items"][0]["grants"][0]
        self.assertEqual(grant["scc"], "restricted")
        self.assertEqual([source["source"] for source in grant["sources"]],
                         ["scc.users_or_groups", "rbac"])

    @patch.object(network.subprocess, "run")
    def test_missing_scc_and_runtime_are_not_inferred_from_template_or_sa(self, run):
        del self.resources["pods"][0]["metadata"]["annotations"]["openshift.io/scc"]
        self.resources["pods"][0]["status"] = {}
        self.resources["pods"][0]["metadata"]["ownerReferences"] = owner("stale-rs")
        run.side_effect = self.oc
        report, _, _ = security.collect_inventory("app", "123")
        pod = report["pods"]["items"][0]
        self.assertIsNone(pod["admission"]["effective_scc"])
        self.assertEqual(pod["admission"]["scc_status"], "not_available")
        self.assertEqual(pod["runtime"]["containers"], [])
        self.assertEqual(report["workloads"]["deployments.apps"]["items"][0]["effective_sccs"], [])

    @patch.object(network.subprocess, "run")
    def test_namespace_roles_cluster_bindings_and_wildcard_group_grants(self, run):
        self.resources[security.SCC_RESOURCE][0]["groups"] = []
        self.resources["rolebindings.rbac.authorization.k8s.io"][0]["roleRef"]["kind"] = "Role"
        self.resources["roles.rbac.authorization.k8s.io"] = [{
            "metadata": {"name": "scc-user", "namespace": "app"},
            "rules": [{
                "apiGroups": ["security.openshift.io"], "resources": ["securitycontextconstraints"],
                "verbs": ["use"], "resourceNames": ["other-scc"],
            }],
        }]
        self.resources["clusterrolebindings.rbac.authorization.k8s.io"] = [{
            "metadata": {"name": "all-accounts"},
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "wildcard",
            },
            "subjects": [{"kind": "Group", "name": "system:serviceaccounts:app"}],
        }]
        self.resources["clusterroles.rbac.authorization.k8s.io"].append({
            "metadata": {"name": "wildcard"},
            "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}],
        })
        run.side_effect = self.oc
        report, _, _ = security.collect_inventory("app", "123")
        grants = report["service_account_authorization"]["items"][0]["grants"]
        self.assertEqual(len(grants), 1)
        self.assertEqual([source["binding"]["name"] for source in grants[0]["sources"]],
                         ["all-accounts"])
        self.resources["roles.rbac.authorization.k8s.io"][0]["rules"][0]["resourceNames"] = ["restricted"]
        report, _, _ = security.collect_inventory("app", "124")
        sources = report["service_account_authorization"]["items"][0]["grants"][0]["sources"]
        self.assertEqual([source["binding"]["name"] for source in sources],
                         ["use-scc", "all-accounts"])

    @patch.object(network.subprocess, "run")
    def test_multiple_sccs_on_same_workload_remain_per_pod(self, run):
        second = copy.deepcopy(self.resources["pods"][0])
        second["metadata"].update(name="web-2", uid="pod-2")
        second["metadata"]["annotations"]["openshift.io/scc"] = "anyuid"
        self.resources["pods"].append(second)
        run.side_effect = self.oc
        report, _, _ = security.collect_inventory("app", "123")
        deployment = report["workloads"]["deployments.apps"]["items"][0]
        self.assertEqual(deployment["effective_sccs"], ["anyuid", "restricted"])
        self.assertEqual([pod["effective_scc"] for pod in deployment["admitted_pods"]],
                         ["restricted", "anyuid"])

    @patch.object(network.subprocess, "run")
    def test_partial_run_persists_errors_and_never_treats_denied_as_empty(self, run):
        self.denied.update({security.SCC_RESOURCE, "pods"})
        run.side_effect = self.oc
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(sys, "argv", ["security_context.py", "-n", "app", "-o", directory]):
                self.assertEqual(security.main(), 2)
            path, = Path(directory).glob("app/resources/security-context/run-*/inventory.json")
            report = json.loads(path.read_text())
            cluster = json.loads((Path(directory) / report["cluster_inventory"]).read_text())
            self.assertEqual(cluster["run_id"], report["run_id"])
            self.assertEqual(cluster["sccs"]["status"], "error")
            self.assertIsNone(cluster["sccs"]["items"])
            self.assertEqual(report["pods"]["status"], "error")
            self.assertEqual(report["service_account_authorization"]["status"], "incomplete")
            self.assertEqual(report["roles"]["status"], "not_configured")

    @patch.object(network.subprocess, "run")
    def test_discovery_absence_and_failure_are_distinct(self, run):
        self.discovered.clear()
        run.side_effect = self.oc
        report, cluster, incomplete = security.collect_inventory("app", "123")
        self.assertFalse(incomplete)
        self.assertEqual(cluster["sccs"]["status"], "not_available")
        self.assertEqual(report["service_account_authorization"]["status"], "not_available")
        self.discovery_failure = True
        _, cluster, incomplete = security.collect_inventory("app", "124")
        self.assertTrue(incomplete)
        self.assertEqual(cluster["sccs"]["status"], "not_collected")
        self.assertEqual(cluster["api_discovery"]["status"], "error")


if __name__ == "__main__":
    unittest.main()
