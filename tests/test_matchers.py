import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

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
        self.assertEqual(kinds(".gitconfig", f"email = {address}"), [])
        self.assertEqual(kinds("dotfiles/gitconfig", f"\temail = {address}"), [])
        self.assertEqual(kinds(".config/git/config", address), [])
        with patch("config.EXCLUDED_EMAILS", ((address, "testing"),)):
            self.assertEqual(kinds("docs/contact.md", address), [])
        self.assertEqual(kinds("docs/contact.md", address), ["personal_email"])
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

    def test_structured_secrets_omit_the_value(self):
        access_key = "AKIA" + ("FAKE" * 4)
        secret = ("A1" * 20)
        session = "c" * 24
        account = "210987" + "654321"
        docs_account = "123456" + "789012"
        fingerprint = ("ab:" * 15) + "cd"
        par_token = "a" * 40
        example_par = "example" * 6
        github = "ghp_" + ("A" * 16)
        stripe = "sk_live_" + ("b" * 8)
        test_stripe = "sk_test_" + ("b" * 16)
        db_password = "s3cr3t" + "-value"
        samples = {
            f"{access_key} {secret}": ["aws_access_key_id", "aws_secret_access_key"],
            f"aws_secret_access_key={secret}": ["aws_secret_access_key"],
            f"AWS_SESSION_TOKEN={session}": ["aws_session_token"],
            f"account_id={account}": ["aws_account_id"],
            f'role = "arn:aws:iam::{account}:user/name"': ["aws_account_id", "aws_arn"],
            "https://bucket.s3.amazonaws.com/obj?X-Amz-Credential=abc&X-Amz-Signature=def": [
                "presigned_s3_url"
            ],
            f"fingerprint={fingerprint}": ["oci_fingerprint"],
            f"https://objectstorage.oraclecloud.com/p/{par_token}": ["oci_par_url"],
            f"token={github}": ["github_token"],
            f"postgres://app:{db_password}@localhost/app": ["database_uri"],
            f"key={stripe}": ["stripe_secret_key"],
        }
        for line, expected in samples.items():
            found = kinds("src/app.js", line)
            self.assertEqual(found, expected, line)
            encoded = json.dumps(found)
            for hidden in (secret, session, account, fingerprint, par_token, github, stripe, db_password):
                self.assertNotIn(hidden, encoded)

        self.assertEqual(kinds("src/app.js", secret), [])
        self.assertEqual(kinds("src/app.js", f"account_id={docs_account}"), [])
        self.assertEqual(kinds("src/app.js", account), [])
        self.assertEqual(kinds("src/app.js", f"arn:aws:iam::{account}:user/name"), ["aws_account_id"])
        self.assertEqual(kinds("src/app.js", f'"arn:aws:iam::{docs_account}:user/name"'), [])
        self.assertEqual(kinds("src/app.js", '"arn:aws:s3:::mybucket"'), [])
        self.assertEqual(kinds("src/app.js", '"arn:aws:ecs:us-east-1:1:task/name"'), [])
        self.assertEqual(
            kinds("src/app.js", '"arn:aws:iam::${AWS::AccountId}:role/name"'),
            [],
        )
        self.assertEqual(kinds("src/app.js", f'"arn:aws:iam::{account}:user/example"'), [])
        self.assertEqual(kinds("src/app.js", "arn:aws:s3:::example-bucket"), [])
        self.assertEqual(kinds("src/app.js", "arn:aws:s3"), [])
        self.assertEqual(
            kinds("src/app.js", "https://bucket.s3.amazonaws.com/obj?X-Amz-Credential=abc"),
            [],
        )
        self.assertEqual(kinds("src/app.js", "ab:cd:ef:01:23:45"), [])
        self.assertEqual(kinds("src/app.js", ("00:" * 15) + "00"), [])
        self.assertEqual(
            kinds("src/app.js", f"https://objectstorage.oraclecloud.com/p/{example_par}"),
            [],
        )
        self.assertEqual(kinds("src/app.js", "ghp_" + ("A" * 10)), [])
        self.assertEqual(kinds("src/app.js", "postgres://app:password@localhost/app"), [])
        self.assertEqual(kinds("src/app.js", "postgres://app@localhost/app"), [])
        self.assertEqual(kinds("src/app.js", test_stripe), [])
        self.assertEqual(kinds("notes.md", f"AWS_SESSION_TOKEN={'changeme' * 4}"), [])

    def test_named_values_omit_the_secret(self):
        cognito_secret = "cog" + ("n" * 12)
        amplify_key = "da" + ("2" * 12)
        oci_token = "oci" + ("t" * 12)
        pool_id = "us-east-1_" + "AbCdEfGhI"
        self.assertEqual(
            kinds("app.py", f"COGNITO_CLIENT_SECRET={cognito_secret}"),
            ["cognito_client_secret"],
        )
        self.assertEqual(
            kinds("app.py", f'"cognitoClientSecret": "{cognito_secret}"'),
            ["cognito_client_secret"],
        )
        self.assertEqual(kinds("app.py", f"COGNITO_USER_POOL_ID={pool_id}"), ["cognito_user_pool_id"])
        self.assertEqual(kinds("app.py", f"client_secret={cognito_secret}"), [])
        self.assertEqual(kinds("app.py", "COGNITO_CLIENT_SECRET=changeme"), [])
        amplify_line = f'"aws_appsync_apiKey": "{amplify_key}"'
        self.assertEqual(kinds("src/aws-exports.js", amplify_line), ["amplify_secret"])
        self.assertEqual(kinds("src/amplifyconfiguration.json", amplify_line), ["amplify_secret"])
        self.assertEqual(kinds("src/config.js", amplify_line), [])
        self.assertEqual(
            kinds("src/aws-exports.js", '"aws_user_pools_web_client_id": "publicclient"'),
            [],
        )
        self.assertEqual(kinds("src/aws-exports.js", '"aws_project_region": "us-east-1"'), [])
        self.assertEqual(filename_kinds("aws-exports.js"), [])
        self.assertEqual(filename_kinds("amplifyconfiguration.json"), [])
        for line in (
            f"OCI_AUTH_TOKEN={oci_token}",
            f"AUTH_TOKEN={oci_token}",
            f"CUSTOMER_SECRET_KEY={oci_token}",
            f"OCIR_PASSWORD={oci_token}",
        ):
            found = kinds("notes.txt", line)
            self.assertEqual(found, ["oci_auth_token"], line)
            encoded = json.dumps(found)
            self.assertNotIn(cognito_secret, encoded)
            self.assertNotIn(amplify_key, encoded)
            self.assertNotIn(oci_token, encoded)
        self.assertEqual(kinds("notes.txt", f"OCI_AUTH_TOKEN={oci_token}.example"), [])
        self.assertEqual(kinds("notes.txt", "OCI_AUTH_TOKEN=changeme"), [])
        self.assertEqual(kinds("notes.txt", f"GITHUB_AUTH_TOKEN={oci_token}"), [])
        self.assertEqual(kinds("notes.txt", f"OCIR_USERNAME={oci_token}"), [])

    def test_high_entropy_runs_after_other_kinds(self):
        secret = "kQ7" + "mN3" + "pL9" + "xR2" + "wT8" + "vY4" + "zH6"
        named_key = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij0123"
        phrase = "kQ7! mN3@ pL9# xR2$ wT8% vY4^ zH6&"
        self.assertGreaterEqual(len(secret), 20)
        self.assertEqual(kinds("app.py", f'db_password="{secret}"'), ["high_entropy_secret"])
        self.assertEqual(kinds("app.py", f"oci_key_passphrase='{secret}'"), ["high_entropy_secret"])
        self.assertEqual(kinds("app.py", f'apiKey="{secret}"'), ["high_entropy_secret"])
        self.assertEqual(kinds("app.py", f'db_password="{phrase}"'), ["high_entropy_secret"])
        self.assertEqual(
            json.dumps(kinds("app.py", f'db_password="{secret}"')),
            '["high_entropy_secret"]',
        )
        self.assertNotIn(secret, json.dumps(kinds("app.py", f'db_password="{secret}"')))
        self.assertEqual(kinds("app.py", f"db_password={secret}"), [])
        self.assertEqual(kinds("app.py", f'db_password="{secret[:19]}"'), [])
        self.assertEqual(kinds("app.py", f'db_password="{"a" * 24}"'), [])
        self.assertEqual(kinds("app.py", f'db_password="{"example" * 5}"'), [])
        self.assertEqual(kinds("app.py", 'TEMP_PASSWORD="$(openssl rand -base64 32)"'), [])
        self.assertEqual(
            kinds("app.py", 'PASSWORD_RULES="Use 12 characters and a number today"'),
            [],
        )
        self.assertEqual(
            kinds("app.py", "db_password=12345678-1234-4abc-8def-123456789abc"),
            [],
        )
        self.assertEqual(kinds("app.py", f"color={secret}"), [])
        self.assertEqual(kinds("package-lock.json", f"db_password={secret}"), [])
        self.assertEqual(kinds("yarn.lock", f"token={secret}"), [])
        self.assertEqual(
            kinds("app.py", f"aws_secret_access_key={named_key}"),
            ["aws_secret_access_key"],
        )
        self.assertEqual(
            kinds(".env.example", f"PASSWORD={secret}"),
            ["env_example_secret"],
        )


if __name__ == "__main__":
    unittest.main()
