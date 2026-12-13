# repo-scan-893

Scheduled scan of public GitHub repositories owned by `ltm893`. A container
Lambda clones each repository into `/tmp`, reads every branch, and publishes
match locations to Amazon SNS. The message names the repository, branch,
commit, path, and kind of match. It does not include the secret value.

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
- An AWS secret access key named as such or sitting on the same line as an access key id, a long `aws_session_token`, a labeled 12-digit account id, an `arn:aws` name, and a pre-signed S3 URL that has both `X-Amz-Credential` and `X-Amz-Signature`. Documentation account `123456789012`, all-zero accounts, and names containing `example` are allowed
- An OCI API key fingerprint, and an object-storage pre-authenticated URL with a long `/p/` token
- A GitHub token prefix (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), a database URL with a real password, and a live Stripe secret key (`sk_live_` or `rk_live_`)
- A committed `.env` file, or a real password or token in an example env file
- A Cognito user pool id or identity pool id
- A full OCID (`ocid1.` with a long tail). Values that end in `.example` are allowed
- A personal email address in tracked file content
- The PIN `8930` when it is shown as a working credential. It is allowed where the code or docs say that `8930` is rejected, including `lib/login-pins.js`
- These paths even when the file is empty: `.aws/credentials`, `.aws/config`, `.oci/config`, `terraform.tfstate` (including `.tfstate` backups), `wallet.zip`, `cwallet.sso`, `ewallet.p12`, `tnsnames.ora`, and private-key filenames (`id_rsa`, `id_ed25519`, `id_ecdsa`, `.pem`, `.ppk`, `.p8`). A `BEGIN PRIVATE KEY` header in another file is still reported as a private key.

Binary files are skipped except for those filenames. `node_modules` and `vendor` are skipped.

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

# Push a unique tag to the stack's ECR repository, then deploy again with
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
