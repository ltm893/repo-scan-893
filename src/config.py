"""Repositories this function is allowed to scan.

The owner is fixed. Forks owned by any other account are never requested.
"""

OWNER = "ltm893"

REPOSITORIES = (
    "calendar-893",
    "cloud-store-893",
    "cognito-s3-stack-893",
    "dropbox-893",
    "LetterToDictionary",
    "mileage-expense-tracker-893",
    "music-player-893",
    "pdf-search-893",
    "video-convert-893",
    "web-app-893",
)

TOKEN_SECRET_ID = "repo-scan-893/github-token"

# (address, type). These are not reported as personal_email.
# Testing addresses stay in old commits and are being removed from new files.
# History is not rewritten.
EXCLUDED_EMAILS = (
    ("ltm893@icloud.com", "repo_owner"),
    ("Wenner2026@gmail.com", "testing"),
    ("other@gmail.com", "testing"),
    ("testuser@forktest2.com", "testing"),
)

# Optional ticket baked into this file. Leave this blank.
# Recorded tickets live in the stack's private state.json object.
GITHUB_TICKET = ""

# (repository, commit, path, kind, remediation, github_ticket)
# Shown on every branch that can still reach the commit.
# A blank github_ticket uses GITHUB_TICKET, then the S3 state object.
REMEDIATIONS = (
    (
        "cognito-s3-stack-893",
        "400fc92578fac5c790caec2018f7e83382cfb92f",
        "CONTEXT.md",
        "cognito_user_pool_id",
        "Opened a GitHub ticket to purge this commit. The branches were not force-pushed.",
        "",
    ),
)

KINDS = (
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_session_token",
    "aws_account_id",
    "aws_arn",
    "presigned_s3_url",
    "private_key",
    "committed_env_file",
    "env_example_secret",
    "cognito_user_pool_id",
    "cognito_identity_pool_id",
    "cognito_client_secret",
    "amplify_secret",
    "ocid",
    "oci_fingerprint",
    "oci_par_url",
    "oci_auth_token",
    "github_token",
    "database_uri",
    "stripe_secret_key",
    "personal_email",
    "pin_credential",
    "aws_shared_credentials",
    "oci_config_file",
    "terraform_state",
    "database_wallet",
    "private_key_file",
    "high_entropy_secret",
)
