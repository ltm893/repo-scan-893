# repo-scan-893

Scheduled scan of public GitHub repositories owned by `ltm893`. Those
repositories use AWS and OCI, and the checks follow that: access keys, Cognito,
Amplify, and ARNs on the AWS side, and OCIDs, fingerprints, auth tokens, and
wallet files on the OCI side. A container Lambda clones each repository into
`/tmp`, reads every branch, and publishes match locations to Amazon SNS. The
message names the repository, branch, commit, path, and kind of match. It does
not include the secret value.

EventBridge runs the scan once a day. Public clones do not use a token. There
is no database and no login page.

## Repositories

`calendar-893`, `cloud-store-893`, `cognito-s3-stack-893`, `dropbox-893`,
`LetterToDictionary`, `mileage-expense-tracker-893`, `music-player-893`,
`pdf-search-893`, `video-convert-893`, `web-app-893`.

Forks owned by other accounts are not listed or cloned. A commit that is
reachable only by an old SHA is not scanned and is not deleted. Removing that
kind of commit is outside what this function can do.

## What is flagged

- AWS access key IDs (`AKIA` / `ASIA`) and PEM private keys
- A committed `.env` file, or a real password or token in an example env file
- A Cognito user pool id or identity pool id
- A full OCID (`ocid1.` with a long tail). Values that end in `.example` are allowed
- A personal email address in tracked file content. An address in `.gitconfig`, `gitconfig`, or `.config/git/config` is allowed
- The PIN `8930` when it is shown as a working credential. It is allowed where the code or docs say that `8930` is rejected, including `lib/login-pins.js`

### Wave 1: filenames

These paths are flagged from the diff header, including when the file is empty:

- `.aws/credentials` and `.aws/config`
- `.oci/config`
- Terraform state: a name ending in `.tfstate` or `.tfstate.backup`, unless it ends in `.example`
- Database wallet files: `wallet.zip`, `cwallet.sso`, `ewallet.p12`, `tnsnames.ora`
- Private-key filenames: `id_rsa`, `id_ed25519`, `id_ecdsa`, and names ending in `.pem`, `.ppk`, or `.p8` (including `oci_api_key.pem`). `id_rsa.pub` is allowed

A `BEGIN PRIVATE KEY` header in another file is still reported as a private key. Binary files are skipped except for those filenames. `node_modules` and `vendor` are skipped.

### Wave 2: structured values

These are flagged from an added line. The matched text is not published.

- An AWS secret access key assigned to `aws_secret_access_key`, or a 40-character value on the same line as an access key id. A 40-character string on its own is allowed
- An `aws_session_token` whose value is at least 20 characters and is not a placeholder
- A 12-digit account id next to an account-id label, or the account field inside an ARN. A bare 12-digit number, `000000000000`, and the documentation account `123456789012` are allowed
- A quoted `arn:aws`, `arn:aws-us-gov`, or `arn:aws-cn` value whose account field is 12 digits. Template accounts, empty accounts, names containing `example`, and the accounts above are allowed
- A pre-signed S3 URL that has both `X-Amz-Credential` and `X-Amz-Signature` on the same line
- An OCI API key fingerprint of 16 colon-separated hex pairs. All zeros and all `f` are allowed
- An object-storage pre-authenticated URL whose `/p/` token is at least 40 characters. A token that is only `example` is allowed
- A GitHub token prefix (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, or `github_pat_`) followed by at least 16 characters
- A `postgres`, `postgresql`, `mysql`, `mongodb`, `mongodb+srv`, or `oracle` URL that includes a real password
- A live Stripe secret key (`sk_live_` or `rk_live_`). `sk_test_` is allowed

### Wave 3: named values

These are flagged from an assignment. The matched text is not published.

- A Cognito client secret in any file: the name contains both `cognito` and `client_secret`, and the value looks real. User pool ids and identity pool ids stay their own kinds
- An API key or client secret inside `amplifyconfiguration.json` or `aws-exports.js`. The file itself is allowed, and public Amplify endpoints are allowed
- An OCI `AUTH_TOKEN`, `OCI_AUTH_TOKEN`, `CUSTOMER_SECRET_KEY`, or OCIR password. Placeholders and values ending in `.example` are allowed

### Wave 4: entropy

This runs after the other checks. A line that already matched is not flagged again. The matched text is not published.

- A quoted value assigned to a name containing `password`, `secret`, `token`, `api_key`, `bearer`, or `passphrase`, when it is at least 20 characters. Entropy must be at least 4 bits per character, or 4.5 when the value contains spaces. Shell substitutions, UUIDs, placeholders, and lockfiles are allowed. An OCI key passphrase is included when the name says `passphrase`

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

## Private repositories later

Leave the token out of this repository and out of the image. Store it in
Secrets Manager under `repo-scan-893/github-token` as either a raw token or
`{"token":"..."}`. The function reads that secret only if a clone is private.
The secret is not created here.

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
