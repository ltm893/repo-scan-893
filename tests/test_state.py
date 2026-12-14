import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from state import apply_ticket, save_issue_ticket, tickets_in


class StateTests(unittest.TestCase):
    def test_upsert_replaces_the_same_issue_and_blank_removes_it(self):
        commit = "a" * 40
        state = apply_ticket({"tickets": []}, "calendar-893", commit.upper(), "notes.txt", "ocid", "11")
        state = apply_ticket(state, "calendar-893", commit, "notes.txt", "ocid", "48211")
        state = apply_ticket(state, "dropbox-893", "b" * 40, "other.txt", "ocid", "9")
        self.assertEqual(len(state["tickets"]), 2)
        found = tickets_in(state)
        self.assertEqual(found[("calendar-893", commit, "notes.txt", "ocid")], "48211")
        self.assertEqual(found[("dropbox-893", "b" * 40, "other.txt", "ocid")], "9")
        state = apply_ticket(state, "calendar-893", commit, "notes.txt", "ocid", "")
        self.assertNotIn(("calendar-893", commit, "notes.txt", "ocid"), tickets_in(state))

    def test_save_writes_one_object_without_the_bucket_name(self):
        import state

        stored = {}

        def read():
            return stored.get("body")

        def write(body):
            stored["body"] = body

        state._cache = None
        with patch.dict(os.environ, {"STATE_BUCKET": "state-bucket"}), patch("state._read_raw", read), patch(
            "state._write_raw", write
        ):
            save_issue_ticket("calendar-893", "c" * 40, "notes.txt", "ocid", "48211")
        body = stored["body"]
        self.assertNotIn(b"state-bucket", body)
        parsed = json.loads(body)
        self.assertEqual(parsed["tickets"][0]["githubTicket"], "48211")
        self.assertEqual(parsed["tickets"][0]["commit"], "c" * 40)
        state._cache = None


if __name__ == "__main__":
    unittest.main()
