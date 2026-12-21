import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import anonymization


class AnonymizationTest(unittest.TestCase):
    def test_provider_key_patterns_are_redacted(self):
        fixtures = [
            "openai_api_key=sk-openai1234567890abcdefghijklmnop",
            "anthropic-key: sk-ant-anthropic1234567890abcdefghij",
            "google_api_key=AIza1234567890abcdefghijklmnop",
            "github_token=ghp_1234567890abcdefghijklmnop",
            "gitlab_token=glpat-1234567890abcdefghijklmnop",
            "slack_token=xoxb-1234567890-abcdefghij",
            "stripe_key=sk-not-a-real-key-1234567890abcdefghijklmnop",
            "aws_access_key=AKIAIOSFODNN7EXAMPLE",
        ]

        for fixture in fixtures:
            with self.subTest(fixture=fixture):
                redacted, found = anonymization.mask_sensitive_data(fixture)
                self.assertTrue(found)
                for secret_fragment in (
                    "sk-openai", "sk-ant-", "AIza", "ghp_", "glpat-", "xoxb-", "sk-not-a-real-key", "AKIA",
                ):
                    if secret_fragment in fixture:
                        self.assertNotIn(secret_fragment, redacted)

    def test_representative_personal_and_infrastructure_values_are_redacted(self):
        fixture = (
            "email=person@example.com password: fake-password123 "
            "authorization=Bearer fakebearertoken123456 "
            "clientSecret=fake-client-secret123"
        )
        redacted, found = anonymization.mask_sensitive_data(fixture)
        self.assertTrue(found)
        self.assertNotIn("person@example.com", redacted)
        self.assertNotIn("fake-password123", redacted)
        self.assertNotIn("fakebearertoken123456", redacted)
        self.assertNotIn("fake-client-secret123", redacted)


if __name__ == "__main__":
    unittest.main()
