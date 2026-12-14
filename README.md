# repo-scan-893

Performs scheduled scans of public GitHub repositories for sensitive info and sends an email with its findings.

Built with an AWS administrator account.

## Repositories

The repositories are for apps hosted in AWS and OCI.

`calendar-893`, `cloud-store-893`, `cognito-s3-stack-893`, `dropbox-893`,
`LetterToDictionary`, `mileage-expense-tracker-893`, `music-player-893`,
`pdf-search-893`, `video-convert-893`, `web-app-893`.

Forks owned by other accounts are not listed or cloned. A commit that is
reachable only by an old SHA is not scanned and is not deleted. Removing that
kind of commit is outside what this function can do.

## Components

- **Lambda** clones each repository into `/tmp` and reads every branch. Public clones do not use a token.
- **EventBridge** runs the scan once a day.
- **Amazon SNS** emails the repository, branch, commit, path, and kind. A finding listed in `REMEDIATIONS` in `src/config.py` also includes the remediation and, when set, the GitHub ticket number. The message does not include the secret value.
- **Amazon ECR** stores the function image.

There is no database and no login page.

## What is flagged

The kind names are built in `src/config.py` (`KINDS`). The check for each kind is built in `src/matchers.py`. The message does not include the matched text.

| Kind | What is flagged | Allowed |
| --- | --- | --- |
| `aws_access_key_id` | An `AKIA` or `ASIA` access key id | |
| `private_key` | A PEM private-key header | |
| `committed_env_file` | A committed `.env` file | Example env files |
| `env_example_secret` | A real password or token in an example env file | Placeholders |
| `cognito_user_pool_id` | A Cognito user pool id | |
| `cognito_identity_pool_id` | A Cognito identity pool id | |
| `ocid` | A full OCID | Values that end in `.example` |
| `personal_email` | A personal email in tracked file content | Addresses in `EXCLUDED_EMAILS` in `src/config.py` (`repo_owner` or `testing`), plus `.gitconfig`, `gitconfig`, and `.config/git/config` |
| `pin_credential` | PIN `8930` shown as a working credential | Lines that say `8930` is rejected, including `lib/login-pins.js` |
| `aws_shared_credentials` | `.aws/credentials` or `.aws/config`, even when empty | |
| `oci_config_file` | `.oci/config`, even when empty | |
| `terraform_state` | A name ending in `.tfstate` or `.tfstate.backup` | Names ending in `.example` |
| `database_wallet` | `wallet.zip`, `cwallet.sso`, `ewallet.p12`, or `tnsnames.ora` | |
| `private_key_file` | `id_rsa`, `id_ed25519`, `id_ecdsa`, `.pem`, `.ppk`, or `.p8` | `id_rsa.pub` |
| `aws_secret_access_key` | Named `aws_secret_access_key`, or a 40-character value on the same line as an access key id | A 40-character string on its own |
| `aws_session_token` | An `aws_session_token` of at least 20 characters | Placeholders |
| `aws_account_id` | 12 digits next to an account-id label, or the account field inside an ARN | A bare number, `000000000000`, and `123456789012` |
| `aws_arn` | A quoted `arn:aws`, `arn:aws-us-gov`, or `arn:aws-cn` value with a 12-digit account | Template accounts, empty accounts, `example`, and the accounts above |
| `presigned_s3_url` | A line with both `X-Amz-Credential` and `X-Amz-Signature` | |
| `oci_fingerprint` | 16 colon-separated hex pairs | All zeros and all `f` |
| `oci_par_url` | A pre-authenticated URL whose `/p/` token is at least 40 characters | A token that is only `example` |
| `github_token` | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, or `github_pat_` plus at least 16 characters | |
| `database_uri` | A `postgres`, `mysql`, `mongodb`, or `oracle` URL with a real password | A URL without a real password |
| `stripe_secret_key` | `sk_live_` or `rk_live_` | `sk_test_` |
| `cognito_client_secret` | A name containing `cognito` and `client_secret` with a real-looking value | Pool ids, which stay their own kinds |
| `amplify_secret` | An API key or client secret inside `amplifyconfiguration.json` or `aws-exports.js` | The file itself and public endpoints |
| `oci_auth_token` | `AUTH_TOKEN`, `OCI_AUTH_TOKEN`, `CUSTOMER_SECRET_KEY`, or an OCIR password | Placeholders and values ending in `.example` |
| `high_entropy_secret` | A quoted value on a `password`, `secret`, `token`, `api_key`, `bearer`, or `passphrase` name, at least 20 characters, after the other checks. Entropy is at least 4 bits per character, or 4.5 when the value contains spaces | Shell substitutions, UUIDs, placeholders, lockfiles, and a line that already matched |

An address in `EXCLUDED_EMAILS` is not reported in any file, including old commits. `repo_owner` is the repository owner's address. `testing` addresses are being removed from new files and left in history, which is not rewritten.

## Notification

Subscribe an email address to the `repo-scan-893` SNS topic. Keep the address
and the topic ARN out of this repository.

```bash
TOPIC_ARN=$(aws cloudformation describe-stacks \
  --stack-name repo-scan-893 \
  --query "Stacks[0].Outputs[?OutputKey=='TopicArn'].OutputValue" \
  --output text)

aws sns subscribe \
  --topic-arn "$TOPIC_ARN" \
  --protocol email \
  --notification-endpoint "$EMAIL"
```

Confirmation is a required step. AWS sends a message from AWS Notifications
with the subject "AWS Notification - Subscription Confirmation". Open that
message and choose **Confirm subscription**. Until that link is opened, the
subscription stays at `PendingConfirmation` and scan results are not delivered.
Messages published before confirmation are not sent later, so run the scan
again after the subscription is confirmed.

The function publishes only when there is a match or a repository could not be
scanned.

`REMEDIATIONS` in `src/config.py` records a finding that remains reachable from a branch while GitHub finishes removing it. Each record is the repository, commit, path, kind, and remediation. Both branches that reach that commit show the same remediation. Set a GitHub ticket number with `python3 record_ticket.py <number>`. The number is stored in the stack's private `state.json` object, keyed by repository, commit, path, and kind. It is not written into this repository. The demo shows each issue and asks for a ticket number. Press Enter for `none` to leave that issue without a ticket. It does not ask when no issues were found.

## Deploy

The function image has to exist before the Lambda resource is created.

```bash
aws cloudformation deploy \
  --template-file template.yaml \
  --stack-name repo-scan-893 \
  --parameter-overrides DeployFunction=false ImageUri=unused \
  --capabilities CAPABILITY_NAMED_IAM

aws ecr get-login-password --region us-east-1 \
  | docker login --username AWS --password-stdin "<account>.dkr.ecr.us-east-1.amazonaws.com"

docker buildx build --platform linux/arm64 --provenance=false --sbom=false \
  -t repo-scan-893:build .

# Tags are immutable. Name the image with the waves it contains, plus a timestamp:
#   TAG=build-wave1-wave2-$(date +%Y%m%d%H%M%S)
# Push that tag to the stack's ECR repository, then deploy again with
# DeployFunction=true and ImageUri set to repository@sha256:...
```

Cost in us-east-1 is well under $1 per month: one short daily Lambda run,
a private container registry, an encrypted SNS topic, and 14 days of logs.
The function is not attached to a VPC, so it can reach GitHub without a NAT
gateway. Add the Secrets Manager secret only when a private repository exists
(about $0.40 per month).

## Tests

```bash
python3 -m unittest discover -s tests -v
```
