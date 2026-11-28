# AWS credential revocation, measured

A test harness that measures **how long revoked AWS credentials keep working**, per revocation method, service, region and connection mode.

It goes with the article **[We revoked AWS credentials 410 times. Here's how long they kept working.](https://builder.aws.com/content/3Mhl4zqSzLG7sl4tWLCBsgZ5Ryp/we-revoked-aws-credentials-410-times-heres-how-long-they-kept-working)** on AWS Builder Center.

## Results at a glance

Measured November 26–28, 2026: 410 trials (400 revocation trials + 10 controls), 14,400 measurements, plus 102 trials for presigned URLs.

- IAM, STS, S3 and EC2 start denying revoked credentials within seconds.
- Lambda kept accepting them for about **5 minutes in every trial**, as did DynamoDB on a kept connection.
- With new connections, S3, EC2 and DynamoDB kept accepting some requests for **up to 8–10 minutes**. The worst case was 10 min 46 s.
- No revocation method shortened the tail.
- us-east-1 cut off S3 and DynamoDB much faster than the other regions tested.
- Presigned S3 URLs behaved like their signer's S3 calls: up to about 10 minutes.

Seconds from revocation to the last successful request (p50 / p90 / max), all methods pooled:

| Service | Kept connection | New connection per request |
|---|---|---|
| IAM | 10 / 19 / 36 | 9 / 20 / 74 |
| STS AssumeRole | 17 / 19 / 78 | 44 / 109 / 311 |
| S3 GetObject | 17 / 36 / 577 | 487 / 587 / 615 |
| EC2 DescribeInstances | 18 / 88 / 248 | 295 / 386 / 480 |
| DynamoDB GetItem | 287 / 289 / 290 | 585 / 602 / 646 |
| Lambda Invoke | 283 / 286 / 302 | 279 / 285 / 291 |

> These are observations from two test accounts in six regions, not AWS guarantees. AWS can change this behavior at any time, which is why this harness exists: re-run it.

![Share of revoked credentials still working, by service](charts/survival.png)

![Revocation starts in seconds and ends in minutes, whatever the method](charts/methods.png)

![Median seconds until the last successful request, by region](charts/regions-fresh.png)

## What it measures

| Dimension | Values |
|---|---|
| Revocation method | delete access key, inline `Deny *`, attach `AWSDenyAll`, `AWSDenyAll` as permissions boundary, revoke older sessions (`aws:TokenIssueTime`), SCP `Deny *` |
| Credential type | IAM user access key, STS `AssumeRole` session |
| Probe | IAM `ListAccountAliases`, STS `AssumeRole`, S3 `GetObject`, EC2 `DescribeInstances`, DynamoDB `GetItem`, Lambda `Invoke`, and optionally an S3 presigned URL |
| Region | any; the article used us-east-1, us-west-2, eu-central-1, eu-west-2, ap-southeast-1, sa-east-1 |
| Connection | `reuse` (HTTP keep-alive, like a normal SDK client) or `fresh` (new TCP and TLS connection per request) |

For every trial and every region × service it records the **first denied request** and the **last successful request** after revocation.

## How a trial works

![How a trial works](charts/architecture.png)

1. Create a fresh IAM user (and, for STS trials, a role it assumes). Wait until every probe in every region succeeds 3 times in a row.
2. Start a probe Lambda in each region. Each one calls every service every 100 ms (IAM every 500 ms) with the trial credentials. SDK retries are off, so one probe is exactly one HTTP request.
3. After 15 s of baseline traffic, revoke. **Time zero = when the revoking API call returned**, NTP-corrected against `time.aws.com`.
4. Keep probing until access has been stably denied for `--stop-after` seconds, up to `--max-minutes`. Probe Lambdas chain past the 15-minute Lambda limit.
5. Delete the principal and write `results/<trial>.json` (summary) plus raw gzipped JSONL per region to S3.

## Layout

```
infra/org/        Terraform (optional): a Research OU, a guardrail SCP, two member accounts and a budget
infra/harness/    Terraform: probe Lambdas, probe targets (S3, DynamoDB, Lambda) and roles in every region
harness/          Python orchestrator (uv project)
  probe/          code that runs inside the probe Lambda
  revocation/     python -m revocation trial | batch | cleanup
  analyze.py      tables (p50 / p90 / max), CSV export
  charts.py       the article's charts
  diagram.py      the architecture diagram
charts/           rendered charts used in the article
```

## Prerequisites

- An AWS Organization. You need a management account for SCP trials, plus **dedicated, empty member accounts**. The harness creates and deletes IAM users and roles and attaches deny SCPs, so don't run it in an account with real workloads.
- If your landing zone blocks `iam:CreateUser` / `iam:CreateAccessKey` or restricts regions (Control Tower does by default), put the research accounts in a separate OU. `infra/org` does exactly that.
- Terraform ≥ 1.6, [uv](https://docs.astral.sh/uv/), and AWS CLI profiles for the target account, the second "probe" account and the management account.

## Setup

```bash
# 1. (optional) research OU + accounts
cd infra/org
cp terraform.example.tfvars terraform.tfvars   # fill in
terraform init && terraform apply

# 2. probe infrastructure in every region (writes harness/targets.json)
cd ../harness
cp terraform.example.tfvars terraform.tfvars   # your AWS CLI profile names
terraform init && terraform apply
```

New accounts have a Lambda concurrency limit of 5 per region. The harness keeps 2 of those for the Lambda function it probes, and runs extra probe Lambdas in the second account (`xacct`) to fit 8 parallel trials.

## Running

Set your profile names once (or pass `--profile` / `--mgmt-profile` every time):

```bash
export REVOCATION_PROFILE=<target-profile>
export REVOCATION_MGMT_PROFILE=<mgmt-profile>   # only needed for SCP trials and cleanup
```

```bash
cd harness

# one trial
uv run python -m revocation trial \
  --method inline_deny --cred user_key --conn fresh

# the full matrix, 8 trials in parallel, random order
uv run python -m revocation batch \
  --trials 20 --control-trials 5 --stop-after 600 --max-minutes 30 --out ../results/full

# presigned URLs
uv run python -m revocation batch --services s3,s3_presigned --methods delete_key,inline_deny,revoke_sessions,scp

# tables and charts
uv run python analyze.py ../results/full --csv ../results/full.csv
uv run python charts.py ../results/full --out ../charts

# delete leftover trial users, roles and SCPs (e.g. after Ctrl-C)
uv run python -m revocation cleanup
```

Every trial gets its own fixed 60-minute role credentials, so an SSO session that expires during a long batch can't break a running trial. New trials wait for `aws sso login`.

## Cost and time

The full 410-trial run took about 22 hours (bounded by Lambda concurrency) and cost about **$20** in AWS usage, mostly Lambda duration. Don't enable CloudTrail data events in the research accounts: at 10 requests per second per service per region they become the biggest cost.

## Teardown

```bash
cd infra/harness && terraform destroy
cd ../org && terraform destroy   # closes the member accounts
```

## Caveats

AWS can change caching behavior at any time, and results depend on request rate, client location and API. Re-run before relying on these numbers. See the article's *Limitations* section.

## License

[MIT](LICENSE)
