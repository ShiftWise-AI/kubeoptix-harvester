import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "ci_release", Path(__file__).resolve().parents[1] / "scripts/ci_release.py"
)
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


class ReleaseTests(unittest.TestCase):
    def test_operator_update_uses_shared_updater_and_propagates_failures(self):
        root = Path("operator").resolve()
        digest = "sha256:" + "a" * 64
        with patch.object(release, "run") as run:
            release.update_operator("1.0.6", digest, root)
            run.assert_called_once_with(
                "python3", "hack/update-components.py", "--component", "harvester",
                "--version", "1.0.6", "--digest", digest, cwd=root,
            )
        with patch.object(release, "run", side_effect=subprocess.CalledProcessError(1, ["python3"])):
            with self.assertRaises(subprocess.CalledProcessError):
                release.update_operator("1.0.6", digest, root)
        with patch.object(release, "run") as run:
            with self.assertRaises(ValueError):
                release.update_operator("1.0.6", "latest", root)
            run.assert_not_called()

    def test_validation_builds_are_pr_only_but_release_is_scanned(self):
        workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/ci-release.yml").read_text()
        validation, release_job = workflow.split("\n  release:", 1)
        for name in ("Build validation image", "Require non-root runtime", "Scan validation image"):
            self.assertIn(
                f"- name: {name}\n        if: github.event_name == 'pull_request' || github.event_name == 'merge_group'",
                validation,
            )
        self.assertIn("Scan exact release image", release_job)
        self.assertIn("steps.published.outputs.current == 'true'", release_job)

    def test_branch_matrix_rejects_forks(self):
        cases = [
            ("develop", "feature/change", True),
            ("develop", "fix/change", True),
            ("develop", "copilot/change", True),
            ("main", "develop", True),
            ("main", "fix/change", True),
            ("main", "copilot/fix-release-job-failure", True),
            ("main", "feature/change", False),
            ("main", "copilot/", False),
            ("main", "copilot/change with space", False),
            ("stage", "develop", False),
        ]
        for base, source, expected in cases:
            with self.subTest(base=base, source=source):
                pr = {
                    "base": {"ref": base, "repo": {"full_name": release.REPOSITORY}},
                    "head": {"ref": source, "repo": {"full_name": release.REPOSITORY}},
                }
                self.assertEqual(release.allowed_pr(pr), expected)
                pr["head"]["repo"]["full_name"] = "fork/harvester"
                self.assertFalse(release.allowed_pr(pr))

    @unittest.skipUnless(shutil.which("node"), "Node.js is required to exercise github-script")
    def test_governance_matches_release_branch_policy(self):
        workflow = (Path(__file__).resolve().parents[1] /
                    ".github/workflows/governance.yml").read_text()
        script = textwrap.dedent(workflow.split("          script: |\n", 1)[1])
        harness = """
            const pr = JSON.parse(process.argv[1]);
            const context = {repo: {owner: 'ShiftWise-AI', repo: 'kubeoptix-harvester'},
                             issue: {number: 1}};
            const github = {rest: {pulls: {get: async () => ({data: pr})}}};
            const core = {setFailed: () => {process.exitCode = 1;}};
            (async () => {
        """ + script + "\n})().catch(() => {process.exitCode = 2;});"
        for base, head in (("develop", "feature/change"), ("develop", "fix/change"),
                           ("develop", "copilot/change"), ("main", "develop"),
                           ("main", "fix/change"), ("main", "copilot/fix-release-job-failure"),
                           ("main", "feature/change"), ("main", "copilot/"),
                           ("main", "copilot/change with space"), ("stage", "copilot/change")):
            for local in (True, False):
                with self.subTest(base=base, head=head, local=local):
                    pr = {
                        "base": {"ref": base, "repo": {"id": 1, "full_name": release.REPOSITORY}},
                        "head": {"ref": head, "repo": {
                            "id": 1 if local else 2,
                            "full_name": release.REPOSITORY if local else "fork/harvester",
                        }},
                    }
                    result = subprocess.run(["node", "-e", harness, json.dumps(pr)], check=False)
                    self.assertIn(result.returncode, (0, 1))
                    self.assertEqual(result.returncode == 0, release.allowed_pr(pr))

    def test_version_increments_latest_semver_tag(self):
        self.assertEqual(release.next_version(["1.0.3", "1.0.5", "1.0.4"]), "1.0.6")
        self.assertEqual(release.next_version([]), "1.0.1")
        with self.assertRaises(ValueError):
            release.next_version(["v1.0.5"])

    def test_only_harvester_operator_image_is_replaced(self):
        original = (
            "\t\tHarvesterImage:      registryImage(constants.HarvesterName),\n"
            "\t\tCoreAIImage:         registryImage(constants.CoreAIName),\n"
        )
        reference = release.IMAGE + ":1.0.6@sha256:" + "a" * 64
        updated = release.operator_image(original, reference)
        self.assertIn(f'HarvesterImage:      "{reference}",', updated)
        self.assertIn("CoreAIImage:         registryImage(constants.CoreAIName),", updated)
        with self.assertRaises(ValueError):
            release.operator_image("unexpected contract", reference)

    def test_release_reservation_retries_from_a_fresh_checkout(self):
        previous = Path.cwd()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            remote = root / "remote.git"
            first = root / "first"
            retry = root / "retry"
            subprocess.check_call(
                ["git", "init", "--bare", "--initial-branch=main", str(remote)],
                stdout=subprocess.DEVNULL,
            )
            subprocess.check_call(
                ["git", "clone", str(remote), str(first)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                os.chdir(first)
                release.run("git", "config", "user.name", "CI Test")
                release.run("git", "config", "user.email", "ci@example.invalid")
                Path("README.md").write_text("release source\n")
                release.run("git", "add", "README.md")
                release.run("git", "commit", "-m", "Initial source")
                release.run("git", "push", "origin", "HEAD:refs/heads/main")
                release.run("git", "fetch", "origin", "main")
                source = release.run("git", "rev-parse", "HEAD")
                with patch.object(release, "verify_source"), patch.object(release, "output") as first_output:
                    release.reserve(source)

                subprocess.check_call(
                    ["git", "clone", "--branch", "main", str(remote), str(retry)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                os.chdir(retry)
                with patch.object(release, "verify_source"), patch.object(release, "output") as retry_output:
                    release.reserve(source)

                self.assertEqual(first_output.call_args, retry_output.call_args)
                self.assertEqual(release.run("git", "tag", "--list"), "v1.0.1")
                self.assertIn(
                    f"Release-Source: {source}",
                    release.run("git", "for-each-ref", "--format=%(contents)", "refs/tags/v1.0.1"),
                )
            finally:
                os.chdir(previous)

    def test_workflow_requires_release_queue_and_secret_is_scoped(self):
        workflow = (Path(__file__).resolve().parents[1] /
                    ".github/workflows/ci-release.yml").read_text()
        self.assertIn("queue: max", workflow)
        self.assertIn("environment: quay-release", workflow)
        self.assertIn("needs: [ci-required]", workflow)
        self.assertIn("secrets.OPERATOR_TOKEN", workflow)
        self.assertNotIn("pull_request_target:", workflow)
        download_step = workflow.index("name: Retry Operator Go module download")
        operator_pr_step = workflow.index("name: Open or resume the grouped Operator PR")
        self.assertLess(download_step, operator_pr_step)
        self.assertIn("for attempt in 1 2 3; do", workflow)
        self.assertIn("if go mod download; then", workflow)

    def test_workflow_installs_dependencies_before_tests(self):
        workflow = (Path(__file__).resolve().parents[1] /
                    ".github/workflows/ci-release.yml").read_text()
        validate = workflow.split("  validate:\n", 1)[1].split("  ci-required:\n", 1)[0]
        release_job = workflow.split("  release:\n", 1)[1]
        install = "python -m pip install -r requirements.txt"
        self.assertLess(validate.index(install), validate.index("python -m unittest discover"))
        self.assertLess(release_job.index("python scripts/ci_release.py reserve"), release_job.index(install))
        self.assertLess(release_job.index(install), release_job.index("python -m unittest discover"))


if __name__ == "__main__":
    unittest.main()