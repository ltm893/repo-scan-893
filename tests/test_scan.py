import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from scan import scan_git_dir, skip_reason

ROOT = Path(__file__).resolve().parents[1]
GIT_ENV = os.environ.copy()
GIT_ENV.update(
    {
        "GIT_AUTHOR_NAME": "repo-scan-test",
        "GIT_AUTHOR_EMAIL": "repo-scan-test@example.com",
        "GIT_COMMITTER_NAME": "repo-scan-test",
        "GIT_COMMITTER_EMAIL": "repo-scan-test@example.com",
        "GIT_CONFIG_NOSYSTEM": "1",
    }
)


def git(cwd, *args):
    template = Path(cwd) / ".git-template"
    template.mkdir(exist_ok=True)
    env = GIT_ENV.copy()
    env["GIT_TEMPLATE_DIR"] = str(template)
    result = subprocess.run(
        ["git", "-c", "user.name=repo-scan-test", "-c", "user.email=repo-scan-test@example.com", *args],
        cwd=cwd,
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise AssertionError(result.stderr or result.stdout)


def rev_parse(cwd, ref="HEAD"):
    return subprocess.check_output(["git", "rev-parse", ref], cwd=cwd, text=True).strip()


class HistoryScanTests(unittest.TestCase):
    def test_full_branch_history_skips_rejected_pin_and_dangling_sha(self):
        access_key = "AKIA" + ("FAKE" * 4)
        dangling_key = "ASIA" + ("FAKE" * 4)
        private_header = "-----BEGIN " + "PRIVATE KEY-----"
        address = "scan-fixture@" + "gmail.com"
        long_tail = "b" * 60
        ocid = f"ocid1.tenancy.oc1..{long_tail}"
        allowed_ocid = f"ocid1.tenancy.oc1..{long_tail}.example"
        pool = "us-west-2_" + "Zy98Xw76V"
        identity = "eu-central-1:" + "abcdefab-cdef-abcd-efab-cdefabcdefab"

        scratch = ROOT / ".tmp-tests"
        scratch.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as tmp:
            root = Path(tmp)
            git(root, "init", "-b", "main")
            (root / "lib").mkdir()
            (root / "lib" / "login-pins.js").write_text(
                "const INSECURE_PIN = '8930';\n"
                "if (cashier === INSECURE_PIN) {\n"
                "  throw new Error('CASHIER_PIN and ADMIN_PIN must not be 8930.');\n"
                "}\n",
                encoding="utf-8",
            )
            (root / ".env.example").write_text(
                "# The server refuses to start when this is missing or 8930.\n"
                "CASHIER_PIN=\n"
                "API_TOKEN=replace-me\n"
                "CLIENT_SECRET=s3cr3t-value\n",
                encoding="utf-8",
            )
            (root / ".env").write_text("CASHIER_PIN=8930\n", encoding="utf-8")
            (root / "docs").mkdir()
            (root / "docs" / "contact.md").write_text(address + "\n", encoding="utf-8")
            (root / "docs" / "placeholder.md").write_text(
                "user@example.com\n", encoding="utf-8"
            )
            (root / "ids.txt").write_text(
                f"{pool}\n{identity}\n{ocid}\n{allowed_ocid}\n",
                encoding="utf-8",
            )
            git(root, "add", ".")
            git(root, "commit", "-m", "initial")

            git(root, "checkout", "-b", "feature")
            (root / "leaked.txt").write_text(
                access_key + "\n" + private_header + "\n",
                encoding="utf-8",
            )
            git(root, "add", "leaked.txt")
            git(root, "commit", "-m", "add leak")
            leak_commit = rev_parse(root)
            (root / "leaked.txt").write_text("removed\n", encoding="utf-8")
            git(root, "add", "leaked.txt")
            git(root, "commit", "-m", "remove leak")
            feature_tip = rev_parse(root)

            git(root, "checkout", "main")
            (root / "dangling.txt").write_text(dangling_key + "\n", encoding="utf-8")
            git(root, "add", "dangling.txt")
            git(root, "commit", "-m", "dangling only")
            dangling = rev_parse(root)
            git(root, "reset", "--hard", "HEAD~1")

            findings = scan_git_dir(root, "fixture")
            encoded = json.dumps(findings)
            for secret in (access_key, dangling_key, private_header, address, ocid, "8930", "s3cr3t-value"):
                self.assertNotIn(secret, encoded)

            self.assertTrue(all(set(item) == {"repository", "branch", "commit", "path", "kind"} for item in findings))
            main = [item for item in findings if item["branch"] == "main"]
            feature = [item for item in findings if item["branch"] == "feature"]

            self.assertIn("env_example_secret", {item["kind"] for item in main})
            self.assertIn("committed_env_file", {item["kind"] for item in main})
            self.assertIn("pin_credential", {item["kind"] for item in main})
            self.assertIn("personal_email", {item["kind"] for item in main})
            self.assertIn("ocid", {item["kind"] for item in main})
            self.assertIn("cognito_user_pool_id", {item["kind"] for item in main})
            self.assertIn("cognito_identity_pool_id", {item["kind"] for item in main})
            self.assertFalse(any(item["path"] == "lib/login-pins.js" for item in findings))
            self.assertFalse(any(item["path"] == "docs/placeholder.md" for item in findings))
            self.assertTrue(any(item["path"] == "docs/contact.md" for item in main))

            self.assertTrue(
                any(
                    item["kind"] == "aws_access_key_id"
                    and item["commit"] == leak_commit
                    and item["path"] == "leaked.txt"
                    for item in feature
                )
            )
            self.assertTrue(any(item["kind"] == "private_key" and item["commit"] == leak_commit for item in feature))
            self.assertNotEqual(leak_commit, feature_tip)
            self.assertFalse(any(item["kind"] == "aws_access_key_id" for item in main))
            self.assertNotIn(dangling, {item["commit"] for item in findings})
            self.assertFalse(any(item["path"] == "dangling.txt" for item in findings))
            kind = subprocess.check_output(
                ["git", "cat-file", "-t", dangling], cwd=root, text=True
            ).strip()
            self.assertEqual(kind, "commit")

    def test_empty_filenames_are_flagged_from_history(self):
        scratch = ROOT / ".tmp-tests"
        scratch.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as tmp:
            root = Path(tmp)
            git(root, "init", "-b", "main")
            files = {
                ".aws/credentials": "aws_shared_credentials",
                ".aws/config": "aws_shared_credentials",
                ".oci/config": "oci_config_file",
                "live/terraform.tfstate": "terraform_state",
                "live/prod.tfstate.backup": "terraform_state",
                "db/wallet.zip": "database_wallet",
                "db/cwallet.sso": "database_wallet",
                "db/ewallet.p12": "database_wallet",
                "db/tnsnames.ora": "database_wallet",
                "id_rsa": "private_key_file",
                "keys/oci_api_key.pem": "private_key_file",
                "keys/server.ppk": "private_key_file",
            }
            for path in files:
                destination = root / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(b"")
            for skipped in (
                "live/terraform.tfstate.example",
                "id_rsa.pub",
                "node_modules/id_rsa",
                "vendor/db/wallet.zip",
            ):
                destination = root / skipped
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text("placeholder\n", encoding="utf-8")
            git(root, "add", "-f", ".")
            git(root, "commit", "-m", "add empty credential files")
            introduced = rev_parse(root)
            (root / "id_rsa").unlink()
            git(root, "add", "-u")
            git(root, "commit", "-m", "remove empty key file")

            findings = scan_git_dir(root, "fixture")
            encoded = json.dumps(findings)
            self.assertNotIn("placeholder", encoded)
            self.assertTrue(
                all(
                    set(item) == {"repository", "branch", "commit", "path", "kind"}
                    for item in findings
                )
            )
            found = {(item["path"], item["kind"], item["commit"]) for item in findings}
            for path, kind in files.items():
                self.assertIn((path, kind, introduced), found)
            flagged_paths = {item["path"] for item in findings}
            self.assertNotIn("live/terraform.tfstate.example", flagged_paths)
            self.assertNotIn("id_rsa.pub", flagged_paths)
            self.assertNotIn("node_modules/id_rsa", flagged_paths)
            self.assertNotIn("vendor/db/wallet.zip", flagged_paths)
            self.assertNotEqual(introduced, rev_parse(root))

    def test_structured_secret_removed_later_is_still_reported(self):
        github = "ghp_" + ("A" * 16)
        scratch = ROOT / ".tmp-tests"
        scratch.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as tmp:
            root = Path(tmp)
            git(root, "init", "-b", "main")
            (root / "notes.txt").write_text(f"token={github}\n", encoding="utf-8")
            git(root, "add", "notes.txt")
            git(root, "commit", "-m", "add token")
            introduced = rev_parse(root)
            (root / "notes.txt").write_text("removed\n", encoding="utf-8")
            git(root, "add", "notes.txt")
            git(root, "commit", "-m", "remove token")
            findings = scan_git_dir(root, "fixture")
            encoded = json.dumps(findings)
            self.assertNotIn(github, encoded)
            self.assertTrue(
                any(
                    item["kind"] == "github_token"
                    and item["commit"] == introduced
                    and item["path"] == "notes.txt"
                    for item in findings
                )
            )
            self.assertNotEqual(introduced, rev_parse(root))

    def test_named_secret_removed_later_is_still_reported(self):
        secret = "cog" + ("n" * 12)
        scratch = ROOT / ".tmp-tests"
        scratch.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as tmp:
            root = Path(tmp)
            git(root, "init", "-b", "main")
            (root / "settings.py").write_text(
                f"COGNITO_CLIENT_SECRET={secret}\n", encoding="utf-8"
            )
            git(root, "add", "settings.py")
            git(root, "commit", "-m", "add client secret")
            introduced = rev_parse(root)
            (root / "settings.py").write_text("removed\n", encoding="utf-8")
            git(root, "add", "settings.py")
            git(root, "commit", "-m", "remove client secret")
            findings = scan_git_dir(root, "fixture")
            encoded = json.dumps(findings)
            self.assertNotIn(secret, encoded)
            self.assertTrue(
                any(
                    item["kind"] == "cognito_client_secret"
                    and item["commit"] == introduced
                    and item["path"] == "settings.py"
                    for item in findings
                )
            )
            self.assertNotEqual(introduced, rev_parse(root))

    def test_high_entropy_secret_removed_later_is_still_reported(self):
        secret = "kQ7" + "mN3" + "pL9" + "xR2" + "wT8" + "vY4" + "zH6"
        scratch = ROOT / ".tmp-tests"
        scratch.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as tmp:
            root = Path(tmp)
            git(root, "init", "-b", "main")
            (root / "settings.py").write_text(f'db_password="{secret}"\n', encoding="utf-8")
            git(root, "add", "settings.py")
            git(root, "commit", "-m", "add password")
            introduced = rev_parse(root)
            (root / "settings.py").write_text("removed\n", encoding="utf-8")
            git(root, "add", "settings.py")
            git(root, "commit", "-m", "remove password")
            findings = scan_git_dir(root, "fixture")
            encoded = json.dumps(findings)
            self.assertNotIn(secret, encoded)
            self.assertTrue(
                any(
                    item["kind"] == "high_entropy_secret"
                    and item["commit"] == introduced
                    and item["path"] == "settings.py"
                    for item in findings
                )
            )
            self.assertNotEqual(introduced, rev_parse(root))

    def test_other_accounts_fork_is_skipped(self):
        self.assertEqual(
            skip_reason({"owner": {"login": "someoneelse"}, "fork": True}, "ltm893"),
            "fork owned by another account",
        )
        self.assertEqual(
            skip_reason({"owner": {"login": "someoneelse"}, "fork": False}, "ltm893"),
            "not owned by the configured owner",
        )
        self.assertIsNone(
            skip_reason({"owner": {"login": "ltm893"}, "fork": True}, "ltm893"),
        )
        source = (ROOT / "src" / "scan.py").read_text(encoding="utf-8")
        self.assertNotIn("/forks", source)
        self.assertNotIn("filter-repo", source)
        self.assertNotIn("git push", source)

    def tearDown(self):
        shutil.rmtree("/tmp/repo-scan-893", ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
