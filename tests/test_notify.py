import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from notify import NOTE, build_message
from redact import redact
from scan import select_repositories


class NotifyTests(unittest.TestCase):
    def test_message_has_locations_only_and_states_sha_limit(self):
        secret = "AKIA" + ("FAKE" * 4)
        message = build_message(
            [
                {
                    "repository": "calendar-893",
                    "branch": "dev",
                    "commit": "a" * 40,
                    "path": "src/config.js",
                    "kind": "aws_access_key_id",
                }
            ],
            [],
        )
        encoded = json.dumps(message)
        self.assertNotIn(secret, encoded)
        self.assertEqual(
            set(message["findings"][0]),
            {"repository", "branch", "commit", "path", "kind"},
        )
        self.assertIn("old SHA", message["note"])
        self.assertIn("does not delete", message["note"])
        self.assertEqual(message["note"], NOTE)

    def test_redact_removes_credential_shaped_text(self):
        access_key = "AKIA" + ("FAKE" * 4)
        cleaned = redact(f"Authorization: Bearer ghp_exampletoken {access_key}")
        self.assertNotIn(access_key, cleaned)
        self.assertNotIn("ghp_exampletoken", cleaned)

    def test_event_can_select_only_a_configured_repository(self):
        self.assertEqual(
            select_repositories({"repository": "calendar-893"}),
            ["calendar-893"],
        )
        self.assertEqual(len(select_repositories({"source": "aws.events"})), 10)
        with self.assertRaises(ValueError):
            select_repositories({"repository": "someoneelse/forked-repo"})


if __name__ == "__main__":
    unittest.main()
