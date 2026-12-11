import shutil
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "helm/kubeoptix-harvester"
VALUES = CHART / "values.example.yaml"


@unittest.skipUnless(shutil.which("helm"), "helm is required")
class SecretReaderRbacTests(unittest.TestCase):
    def render(self, *overrides, values_text=None):
        result = subprocess.run(
            [
                "helm", "template", "test-release", str(CHART),
                "--namespace", "install-namespace", "-f",
                "-" if values_text is not None else str(VALUES),
                *overrides,
            ],
            check=True,
            capture_output=True,
            text=True,
            input=values_text,
        )
        return [
            document for document in result.stdout.split("\n---\n")
            if "templates/secret-reader.yaml" in document
        ]

    def test_example_grants_access_across_namespaces(self):
        documents = self.render()
        self.assertEqual(len(documents), 2)
        self.assertIn("kind: ClusterRole\n", documents[0])
        self.assertIn('resources: ["secrets"]', documents[0])
        self.assertIn('verbs: ["list"]', documents[0])
        self.assertNotIn("  namespace:", documents[0])
        self.assertIn("kind: ClusterRoleBinding\n", documents[1])
        self.assertIn("  kind: ClusterRole\n", documents[1])
        self.assertIn("name: shiftwisea-ai-user\n    namespace: shiftwise-ai", documents[1])

    def test_custom_service_account(self):
        documents = self.render(
            "--set", "namespace.name=install-namespace",
            "--set", "serviceAccount.name=collector",
        )
        self.assertEqual(len(documents), 2)
        self.assertIn("  - kind: ServiceAccount\n    name: collector\n"
                      "    namespace: install-namespace", documents[1])

    def test_enabled_for_existing_values_without_the_new_setting(self):
        old_values = VALUES.read_text().replace("  createSecretReader: true\n", "")
        self.assertEqual(len(self.render(values_text=old_values)), 2)

    def test_no_grants_when_disabled(self):
        self.assertEqual(self.render("--set", "rbac.createSecretReader=false"), [])
        self.assertEqual(self.render("--set", "deploy.enabled=false"), [])


if __name__ == "__main__":
    unittest.main()
