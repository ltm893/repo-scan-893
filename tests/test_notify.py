import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from notify import NOTE, build_message
from scan import _emit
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

    def test_recorded_finding_includes_remediation_and_ticket(self):
        commit = "400fc92578fac5c790caec2018f7e83382cfb92f"
        record = (
            "cognito-s3-stack-893",
            commit,
            "CONTEXT.md",
            "cognito_user_pool_id",
            "Opened a GitHub ticket to purge this commit. The branches were not force-pushed.",
            "48211",
        )
        other = {
            "repository": "calendar-893",
            "branch": "dev",
            "commit": "a" * 40,
            "path": "src/config.js",
            "kind": "aws_access_key_id",
        }
        with patch("config.REMEDIATIONS", (record,)):
            findings = []
            emitted = set()
            for branch in ("dev", "main"):
                _emit(
                    findings,
                    emitted,
                    "cognito-s3-stack-893",
                    branch,
                    commit,
                    "CONTEXT.md",
                    "cognito_user_pool_id",
                )
            message = build_message(findings + [other], [])
        self.assertEqual(message["findings"][0]["remediation"], record[4])
        self.assertEqual(message["findings"][0]["githubTicket"], "48211")
        self.assertEqual(message["findings"][1]["githubTicket"], "48211")
        self.assertEqual(message["findings"][0]["branch"], "dev")
        self.assertEqual(message["findings"][1]["branch"], "main")
        self.assertNotIn("remediation", message["findings"][2])
        self.assertNotIn("githubTicket", message["findings"][2])
        self.assertNotIn("48211", json.dumps(message["findings"][2]))

    def test_command_line_ticket_fills_a_blank_record(self):
        commit = "b" * 40
        record = (
            "calendar-893",
            commit,
            "notes.txt",
            "aws_access_key_id",
            "Opened a GitHub ticket.",
            "",
        )
        finding = {
            "repository": "calendar-893",
            "branch": "main",
            "commit": commit,
            "path": "notes.txt",
            "kind": "aws_access_key_id",
        }
        with patch("config.REMEDIATIONS", (record,)), patch("config.GITHUB_TICKET", "55"):
            message = build_message([finding], [])
        self.assertEqual(message["findings"][0]["githubTicket"], "55")
        record_with_ticket = (*record[:5], "48211")
        with patch("config.REMEDIATIONS", (record_with_ticket,)), patch("config.GITHUB_TICKET", "55"):
            message = build_message([finding], [])
        self.assertEqual(message["findings"][0]["githubTicket"], "48211")

    def test_stored_ticket_fills_a_blank_record(self):
        commit = "d" * 40
        record = (
            "calendar-893",
            commit,
            "notes.txt",
            "aws_access_key_id",
            "Opened a GitHub ticket.",
            "",
        )
        finding = {
            "repository": "calendar-893",
            "branch": "dev",
            "commit": commit,
            "path": "notes.txt",
            "kind": "aws_access_key_id",
        }
        with patch("config.REMEDIATIONS", (record,)), patch("config.GITHUB_TICKET", ""), patch.dict(
            os.environ, {"STATE_BUCKET": "state-bucket"}
        ), patch("state.ticket_for", return_value="77"):
            message = build_message([finding], [])
        self.assertEqual(message["findings"][0]["githubTicket"], "77")
        self.assertNotIn("state-bucket", json.dumps(message))

    def test_record_ticket_stores_each_configured_remediation(self):
        from remediation import save_github_ticket

        with patch("state.save_issue_ticket") as save:
            self.assertEqual(save_github_ticket("48211"), "48211")
        self.assertGreaterEqual(save.call_count, 1)
        repository, commit, path, kind, ticket = save.call_args.args
        self.assertEqual(repository, "cognito-s3-stack-893")
        self.assertEqual(commit, "400fc92578fac5c790caec2018f7e83382cfb92f")
        self.assertEqual(path, "CONTEXT.md")
        self.assertEqual(kind, "cognito_user_pool_id")
        self.assertEqual(ticket, "48211")
        with patch("state.save_issue_ticket") as save:
            with self.assertRaises(ValueError):
                save_github_ticket("ticket-48211")
        save.assert_not_called()
        text = (Path(__file__).resolve().parents[1] / "src" / "config.py").read_text(encoding="utf-8")
        self.assertRegex(text, r'(?m)^GITHUB_TICKET = ""$')

    def test_none_clears_a_ticket_and_a_number_sets_one(self):
        from remediation import apply_issue_tickets, issue_key, normalize_ticket

        first = {
            "repository": "cognito-s3-stack-893",
            "branch": "dev",
            "commit": "400fc92578fac5c790caec2018f7e83382cfb92f",
            "path": "CONTEXT.md",
            "kind": "cognito_user_pool_id",
            "githubTicket": "55",
        }
        second = {
            "repository": "cognito-s3-stack-893",
            "branch": "main",
            "commit": "400fc92578fac5c790caec2018f7e83382cfb92f",
            "path": "CONTEXT.md",
            "kind": "cognito_user_pool_id",
            "githubTicket": "55",
        }
        other = {
            "repository": "calendar-893",
            "branch": "dev",
            "commit": "c" * 40,
            "path": "notes.txt",
            "kind": "aws_access_key_id",
        }
        self.assertEqual(normalize_ticket(""), "")
        self.assertEqual(normalize_ticket(" none "), "")
        self.assertEqual(normalize_ticket("48211"), "48211")
        self.assertIsNone(normalize_ticket("ticket"))
        apply_issue_tickets([first, second, other], {issue_key(first): ""})
        self.assertNotIn("githubTicket", first)
        self.assertNotIn("githubTicket", second)
        self.assertNotIn("githubTicket", other)
        apply_issue_tickets([other], {issue_key(other): "48211"})
        self.assertEqual(other["githubTicket"], "48211")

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
