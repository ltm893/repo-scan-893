import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from matchers import (
    classify_added_line,
    filename_kinds,
    is_committed_env,
    is_env_example,
    working_pin,
)


def kinds(path, line):
    return classify_added_line(path, line)


class MatcherTests(unittest.TestCase):
    def test_access_key_and_private_key_kinds_omit_the_value(self):
        access_key = "AKIA" + ("FAKE" * 4)
        header = "-----BEGIN " + "PRIVATE KEY-----"
        found = kinds("src/app.js", f"const key = '{access_key}'")
        self.assertEqual(found, ["aws_access_key_id"])
        self.assertNotIn(access_key, json.dumps(found))
        self.assertEqual(kinds("keys/server.pem", header), ["private_key"])
        self.assertEqual(
            kinds("keys/server.pem", "-----BEGIN CERTIFICATE-----"),
            [],
        )
        self.assertEqual(kinds("src/app.js", "AKIA" + "SHORT"), [])

    def test_env_files_and_example_secrets(self):
        self.assertTrue(is_committed_env(".env"))
        self.assertTrue(is_committed_env("app/.env.production"))
        self.assertTrue(is_env_example(".env.example"))
        self.assertTrue(is_env_example(".env.dev.example"))
        self.assertFalse(is_committed_env(".env.example"))
        self.assertFalse(is_committed_env(".env.dev.example"))
        self.assertEqual(
            kinds(".env.example", "API_TOKEN=replace-me"),
            [],
        )
        self.assertEqual(
            kinds(".env.example", "CASHIER_PIN="),
            [],
        )
        self.assertIn(
            "env_example_secret",
            kinds(".env.example", "CLIENT_SECRET=s3cr3t-value"),
        )
        self.assertNotIn(
            "committed_env_file",
            kinds(".env.example", "CLIENT_SECRET=s3cr3t-value"),
        )

    def test_cognito_and_ocid_placeholders(self):
        pool = "us-east-1_" + "Ab12Cd34E"
        identity = "us-east-1:" + "12345678-1234-1234-1234-1234567890ab"
        self.assertEqual(kinds("stack.tf", pool), ["cognito_user_pool_id"])
        self.assertEqual(kinds("stack.tf", identity), ["cognito_identity_pool_id"])
        self.assertEqual(kinds("stack.tf", "us-east-1_" + "exampleex"), [])
        long_tail = "a" * 60
        real_ocid = f"ocid1.user.oc1..{long_tail}"
        allowed = f"ocid1.user.oc1..{long_tail}.example"
        self.assertEqual(kinds("main.tf", real_ocid), ["ocid"])
        self.assertEqual(kinds("main.tf", allowed), [])
        self.assertEqual(kinds("main.tf", "ocid1.user.oc1..example"), [])
        self.assertNotIn(real_ocid, json.dumps(kinds("main.tf", real_ocid)))

    def test_personal_email_skips_placeholders(self):
        address = "scan-fixture@" + "gmail.com"
        self.assertEqual(kinds("docs/contact.md", address), ["personal_email"])
        self.assertEqual(kinds("docs/contact.md", "user@example.com"), [])
        self.assertEqual(kinds("docs/contact.md", "noreply@github.com"), [])
        self.assertNotIn(address, json.dumps(kinds("docs/contact.md", address)))

    def test_pin_8930_is_allowed_when_rejected(self):
        insecure = "const INSECURE_PIN = '8930';"
        refused = "throw new Error('CASHIER_PIN and ADMIN_PIN must not be 8930.');"
        comment = "The server refuses to start when this is missing or 8930."
        self.assertFalse(working_pin(insecure))
        self.assertFalse(working_pin(refused))
        self.assertFalse(working_pin(comment))
        self.assertEqual(kinds("lib/login-pins.js", insecure), [])
        self.assertEqual(kinds("lib/login-pins.js", refused), [])
        self.assertEqual(kinds("README.md", comment), [])
        self.assertEqual(
            kinds(
                "terraform/variables.tf",
                'condition = var.cashier_pin != "8930"',
            ),
            [],
        )
        self.assertEqual(
            kinds(
                "terraform/variables.tf",
                'description = "Cashier PIN. 8930 is rejected."',
            ),
            [],
        )
        self.assertEqual(
            kinds(
                "terraform/variables.tf",
                'error_message = "The value 8930 is not allowed."',
            ),
            [],
        )
        self.assertEqual(kinds(".env", "CASHIER_PIN=8930"), ["pin_credential"])
        self.assertEqual(kinds("src/auth.js", 'const validPins = ["8930"]'), ["pin_credential"])
        self.assertEqual(kinds("docs/setup.md", "the password is 8930"), ["pin_credential"])
        self.assertEqual(kinds("docs/setup.md", "build 8930"), [])
        self.assertNotIn("8930", json.dumps(kinds(".env", "CASHIER_PIN=8930")))

    def test_filename_kinds_ignore_examples_and_vendor(self):
        self.assertEqual(
            filename_kinds(".aws/credentials"),
            ["aws_shared_credentials"],
        )
        self.assertEqual(
            filename_kinds("home/.aws/config"),
            ["aws_shared_credentials"],
        )
        self.assertEqual(filename_kinds(".oci/config"), ["oci_config_file"])
        self.assertEqual(
            filename_kinds("terraform/terraform.tfstate"),
            ["terraform_state"],
        )
        self.assertEqual(
            filename_kinds("terraform/prod.tfstate.backup"),
            ["terraform_state"],
        )
        self.assertEqual(filename_kinds("terraform/terraform.tfstate.example"), [])
        self.assertEqual(filename_kinds("db/wallet.zip"), ["database_wallet"])
        self.assertEqual(filename_kinds("db/cwallet.sso"), ["database_wallet"])
        self.assertEqual(filename_kinds("db/ewallet.p12"), ["database_wallet"])
        self.assertEqual(filename_kinds("db/tnsnames.ora"), ["database_wallet"])
        self.assertEqual(filename_kinds("id_rsa"), ["private_key_file"])
        self.assertEqual(filename_kinds("keys/oci_api_key.pem"), ["private_key_file"])
        self.assertEqual(filename_kinds("keys/server.ppk"), ["private_key_file"])
        self.assertEqual(filename_kinds("keys/AuthKey.p8"), ["private_key_file"])
        self.assertEqual(filename_kinds("id_rsa.pub"), [])
        self.assertEqual(filename_kinds("node_modules/id_rsa"), [])
        self.assertEqual(filename_kinds("vendor/db/wallet.zip"), [])
        self.assertEqual(json.dumps(filename_kinds("id_rsa")), '["private_key_file"]')


if __name__ == "__main__":
    unittest.main()
