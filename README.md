# AWS account

An overview of an AWS account, running serverless on AWS: what it costs by day, service, project and region, its budgets, the CloudTrail of every day with the events behind it, and findings — suspicious calls and jumps of the costs — on the page and by mail.

Everything is Terraform and AWS managed services: no servers, nothing running between the reports and the page views, so an installation costs cents a month (see [Cost](#cost)). It reads the Cost and Usage Report and the CloudTrail logs the account already writes to S3; Cost Explorer (a cent a request) and CloudTrail Lake are not used.

## Why

**What happened, without the console.** CloudTrail and the cost report are in S3, but reading them means Athena, the Cost Explorer or the console of each service. Here a day of CloudTrail is a page: how many calls, changes, errors and sign-ins, by whom, to what and from where, and every change and error with its request. A click on a principal, a service or an error narrows it all down, and the values add up: a principal and a service are the calls of that principal to that service.

**Being told, not looking.** The rules look at every log file as it arrives — the root user, a sign-in without MFA, CloudTrail stopped, an access key or a user made, administrator rights, a bucket opened to everyone, a port open to the internet, a change in a region nobody uses, a principal or a sign-in address never seen before — and at the costs every day: a budget over its limit, a day that cost twice the usual, a service new this month. Critical findings are mailed at once, the rest come with a daily digest.

**For a small account.** The whole stack fits in the free allowances of a personal or a small team account; no WAF, no Security Hub, no paid query engine.

## Demo

**<https://d7yfghm28t7n6.cloudfront.net>**

The demo is **static files**: the real page of [`web/`](web) with no server behind it, so nothing has to wake up and no sign-in is asked. It shows a **made-up account**, `123456789012`: three months of costs of a small web shop (a website, an orders API, a build server, a little AI assistant new this month) with a spike two days ago and two budgets; thirty days of CloudTrail — Terraform from GitHub Actions, two people signing in through IAM Identity Center, a CI user, a Lambda function and AWS services — with the incidents of [`seed/seed.json`](seed/seed.json): the root user signing in, CloudTrail stopped for a few minutes, a contractor's user made, a security group opened on port 22, failed sign-ins and a sign-in without MFA from a new address, an instance in an unexpected region, a bucket made public, a burst of denied calls, and two CloudTrail Insights; five recommendations of Cost Optimization Hub; and fourteen days of traffic of two sites and an S3 bucket. [`demo/web/account.js`](demo/web/account.js) makes the lines of the reports and of the logs in your browser, dated back from your first visit, and [`demo/web/api.js`](demo/web/api.js) sums and checks them by the rules of the Lambda. Use the filters, the charts, the events and their requests, acknowledge findings, change the rules, the mails you want and the language. New rules in the settings are kept, but the findings already there stay, as on a real site. What you change stays in your browser; **Start over** at the bottom of the page brings the examples back. Every section of the settings is there to look at and click through: the password, two-factor authentication and the backups, the accounts of other users, the sign-in through AWS SSO, "Refresh" and "Load from S3" answer "Not available in the demo" to a change.

## Features

- **Costs** from the Cost and Usage Report 2.0 (a Data Export to S3), read when its manifest arrives, a few times a day: the month by day with a chart split by service, by service, project (the value of a cost allocation tag), region, line type (usage, tax, credits) and usage type, the forecast of the month, the months before.
- **Budgets** from the Budgets API, once a day: actual, forecast and limit.
- **CloudTrail**: every log file read when it arrives — counters of each day (calls, changes, errors, sign-ins; the busiest principals, services, regions, error codes and changes), the events worth showing (changes, errors, sign-ins, the root user, whatever a rule found) with their request for `event_days` (90), and the calls by combination of principal, service, event, region, error and address, which the filters count on.
- **CloudTrail Insights**: an unusual rate of write calls or of API errors found by the trail is a finding, with the baseline, the rate seen, the duration and who made the most calls.
- **Recommendations** of Cost Optimization Hub, from its Data Export: a table under Costs with the monthly savings, the effort, a restart and the project; one that saves at least `savings_min_usd` (1) a month is a finding.
- **Traffic**: the access logs of the sites and buckets of the account from one bucket (`logs_bucket`) — CloudFront standard logs (v2) and S3 server access logs: per source and period (a day, 7, 30 or 90 days, or any days up to 92) the requests, data sent, errors, cache hits and average time, the busiest paths or keys, addresses, countries, clients, referrers, methods or operations, requesters and error codes, and a chart of the days.
- **Periods**: CloudTrail, the traffic and the costs show a day, the last 7, 30 or 90 days, a month of the reports or any days; a drag over a chart picks them.
- **Filters** of a period of CloudTrail, of a period of the traffic and of a month of the costs: a text, a switch or two (only changes, only errors), and values clicked in the lists or in the table of events, all at once; the tiles, lists and the chart show what the filter keeps.
- **Findings** of 20 rules, critical or warning; administrators turn rules off, set the regions where changes are expected and the principals no rule looks at (patterns such as `role/Terraform/*`), and acknowledge findings, one at a time or all the open ones of a type or a severity. The (i) next to a rule says what exactly it looks for.
- **Mails** through SES: critical findings at once (the same rule and principal at most once an hour), a daily digest of the costs, budgets, the day of CloudTrail and the findings; each user picks theirs, in the language of their page.
- **Load from S3**: an administrator reads any days of the CloudTrail logs and the cost reports of their months again — what arrived before the stack, or after the events expired — and keeps them for as long as they say. A day read again replaces what was there, so nothing counts twice; it makes no findings and no mails.
- **Sign-in through AWS SSO**, optional: IAM Identity Center as a SAML identity provider of the user pool, a button on the sign-in page and a tile in the AWS access portal; administrators by their groups in Identity Center, looked up at every token.
- **Charts** in SVG: a click on the legend hides or shows a series, a double click shows it alone.
- **Version**: Settings → Version shows the version of the site and the releases of this repository that came after it.
- **Account**: password change and two-factor authentication with an authenticator app (TOTP), in one tab; the page and the mails in English, Russian, French and Italian.

## How it works

```mermaid
flowchart LR
  B[Browser] --> CF[CloudFront]
  CF -->|page| WEB[(S3: page)]
  CF -->|/api/*| API[API Gateway] --> L[Lambda]
  B -->|sign in| COG[Cognito]
  EXP[Data Export CUR 2.0] --> REP[(S3: reports)]
  CT[CloudTrail trail] --> LOGS[(S3: logs)]
  ACC[CloudFront, S3 access logs] --> ALOGS[(S3: access logs)]
  REP -->|manifest| EB[EventBridge]
  LOGS -->|log file| EB
  ALOGS -->|log file| EB
  EB --> L
  EB2[EventBridge Scheduler, daily] --> L
  L <--> DB[(DynamoDB)]
  L --> BUD[Budgets API]
  L -->|SendEmail| SES[SES]
```

| Part | Service |
| --- | --- |
| Page | S3 + CloudFront, on its own domain or on the `*.cloudfront.net` address |
| Sign-in | Cognito user pool, no self sign-up, optional TOTP; group `admins`; optional SAML provider IAM Identity Center |
| API | API Gateway HTTP API with a Cognito JWT authorizer, Lambda `lambda/app.py` (Python, arm64) |
| Costs | the Cost and Usage Report 2.0 of the account in S3 (`reports_bucket`), CSV gzipped |
| Budgets | Budgets API (`DescribeBudgets`, free), once a day |
| CloudTrail | the trail's bucket of the account (`trail_bucket`), with its Insights |
| Recommendations | the Data Export of Cost Optimization Hub in `reports_bucket` (`coh_prefix`) |
| Traffic | the access logs bucket (`logs_bucket`) |
| Data of the page | DynamoDB on demand, one table |
| Mails | SES from `sender_address` (production) |

The page reads the table only, never S3 or the AWS APIs: everything it shows is what the reports, the logs and the daily job left there.

### Costs

The Data Export writes the report of a month under `<prefix>/data/BILLING_PERIOD=<YYYY-MM>/` and ends every refresh with a manifest under `<prefix>/metadata/`. The manifest wakes the function, which reads every file of the month again and writes its sums (`pk = COST`, `sk = <YYYY-MM>`): in total, by line type, by day, service, region, project, day and service, and the costliest usage types. "Usage" leaves out tax, credits and refunds, and the spikes are looked for in it: a day that cost at least `spike_min_usd` (0.5) and more than `spike_factor` (2) times the median of the 14 days before it. The day looked at is the one before yesterday: yesterday is still filling in.

### CloudTrail

Every new log file (`*/CloudTrail/*.json.gz`; the digests do not match) goes to the function. Files of one day arrive side by side, so the counters of a day are written on condition that nobody wrote them in between, and read again if somebody did. The events of a day keep what is worth showing; a read that worked is only counted. A principal that changed something, or a sign-in address of a principal, seen for the first time is a finding — after a week of learning, so that the first days do not flood the digest.

Each log file also writes a small item of the combinations of its calls (`pk = COMBOS#<day>`), which the daily job folds into one item a day; the filters count on them, so a filter of 14 days reads 14 items. A read has no event name in its combination: there are too many of them.

### Insights, recommendations and traffic

CloudTrail Insights writes under `CloudTrail-Insight/` of the trail's bucket; the start of an insight is a finding. The Data Export of the recommendations writes like the cost report, under `coh_prefix`; its manifest makes the function replace the recommendations (`pk = RECOMMENDATIONS`) and find those worth `savings_min_usd` a month, once each. An access log in `logs_bucket` — `cloudfront/<site>/…` or `s3/<account>/<region>/<bucket>/…` — writes the counts of its requests by day in a small item of its own (`pk = TRAFFIC#<source>#<day>`), which the daily job folds into one item a day, as for the filters of CloudTrail. The requests are also counted by combination of path, status, method, address, country, client, referrer, cache result, requester, error code and hour, packed in the same items (`sk = COMBOS` for a folded day), for the filters of the traffic; the lines of a cost report likewise by day, service, region, project, line type and usage type (`pk = COSTCOMBOS`).

### Load from S3

The function reads only what arrives after it is deployed. Settings → Load from S3 (administrators) asks for days up to yesterday, how many days to keep them, and the CloudTrail logs, the cost reports of their months or both. The job runs in invocations of the function of its own, a day of the logs or a month of the report at a time, hands the rest on to the next while it runs out of time, and shows how far it got; one runs at a time, and it can be stopped. A day is read whole — the files of every region of the day and of the first hour of the next — and replaces the counters, combinations and events of that day; no rule runs on it. The events expire after the days asked, but not before `event_days` after their time, and what the table keeps for good stays so.

## Use the module

The root of this repository is the module, published in the Terraform Registry as [`Tozapid/account-serverless/aws`](https://registry.terraform.io/modules/Tozapid/account-serverless/aws). It makes no providers: the caller passes `aws` (the region of everything but CloudFront) and `aws.global` (`us-east-1`, CloudFront and its certificate). Every release of [`CHANGELOG.md`](CHANGELOG.md) is a tag `vX.Y.Z` and that version (`X.Y.Z`) of the module in the Registry; a site takes a newer version by a newer `version`, and Settings → Version shows the version of the module and the releases after it.

```hcl
module "account" {
  source  = "Tozapid/account-serverless/aws"
  version = "0.6.0"

  providers = {
    aws        = aws
    aws.global = aws.global
  }

  name              = "account"
  domain_name       = "aws.example.com"
  route53_zone_name = "example.com"
  admin_email       = "you@example.com"
  reports_bucket    = "cost-reports-123456789012"
  trail_bucket      = "aws-cloudtrail-logs-123456789012"
  sender_address    = "alert@aws.example.com"
}
```

[`examples/production/main.tf`](examples/production/main.tf) is that with its providers and backend. The inputs:

| Variable | Default | What it is |
| --- | --- | --- |
| `name` | — | Prefix of every resource name; the page bucket adds the account id |
| `admin_email` | — | The first user, an administrator |
| `admin_password` | `""` | Its permanent password; empty: Cognito mails a temporary one |
| `domain_name`, `route53_zone_name` | `""` | The page's name and its public Route 53 zone; empty: the `*.cloudfront.net` address |
| `reports_bucket`, `cur_prefix`, `coh_prefix` | `""`, `cur/cost-and-usage`, `coh/cost-optimization` | The bucket and prefixes of the Data Exports of costs and recommendations; empty bucket: no costs |
| `trail_bucket`, `trail_kms_key_arn` | `""` | The bucket of the trail and its KMS key; empty: no CloudTrail |
| `logs_bucket` | `""` | The bucket of the access logs of the account; empty: no traffic |
| `sender_address` | `""` | From address of the alerts and the digest, on `domain_name`; empty: no mails |
| `ses_identity` | `true` | The module makes `domain_name` the SES identity (`ses.tf`); `false` when the caller manages it |
| `totp_issuer` | `AWS account` | Name of the site in an authenticator app |
| `sso_metadata_url`, `sso_domain_name`, `sso_admin_groups` | `""`, `""`, `[]` | Sign-in through AWS SSO (see below) |
| `demo` | `false` | Public demo: nothing of this account is read, the sign-in published and filled in, no password change or two-factor authentication, read-only administration, no mails |
| `access_logs_bucket` | `""` | Bucket of the access logs of the page itself (see [Access logs](#access-logs)) |
| `site_backup` | `false` | Backups of the whole site to `<name>-backups-<account>` (see [Backups](#backups)) |
| `digest_schedule`, `digest_schedule_timezone`, `cost_tag`, `spike_factor`, `spike_min_usd`, `allowed_regions`, `event_days`, `savings_min_usd`, `releases_repository` | see `variables.tf` | The digest, the rules and the releases Settings → Version compares with |

The zips of the functions are built at plan time in `.build/` of the root module, not of the module: a CI that carries what a plan makes to its apply leaves `.terraform/`, where a module fetched from git lives, behind.

What the account needs, made outside the module (they belong to the account, not to the page):

1. **A Data Export** of the type "Standard data export", table `COST_AND_USAGE_REPORT` (CUR 2.0), daily, CSV gzipped, overwriting, to an S3 bucket in the region of the module; `cur_prefix` is its S3 prefix and its name. The bucket policy has to let `bcm-data-exports.amazonaws.com` and `billingreports.amazonaws.com` write. A cost allocation tag (`cost_tag`, `Project`) splits the costs by project once it is activated in Billing.
2. **A trail** of the management events of all regions to an S3 bucket in the region of the module, without a key prefix (the load reads `AWSLogs/<account>/CloudTrail/…`); `trail_kms_key_arn` if it is encrypted with KMS.
3. Optional: **Cost Optimization Hub** with Compute Optimizer enrolled, and a Data Export of the table `COST_OPTIMIZATION_RECOMMENDATIONS` to the same bucket (it needs the service-linked role `AWSServiceRoleForBCMDataExports`; the first export may fail for up to a day after the enrollment). **Insights** on the trail (`ApiCallRateInsight`, `ApiErrorRateInsight`), charged per event analysed. A bucket of **access logs** for `logs_bucket`, whose policy lets `delivery.logs.amazonaws.com` write under `cloudfront/` and `logging.s3.amazonaws.com` under `s3/`; each site turns on its CloudFront standard logs (v2) into it, and each bucket read without CloudFront its server access logs.
4. **EventBridge notifications** on the buckets (`aws_s3_bucket_notification` with `eventbridge = true`, or Properties → Amazon EventBridge in the console): the new manifests and log files reach the function through them.

Steps to production:

1. Pick a fresh `name` (and state key): production is a separate deployment, not a change of the demo.
2. The domain needs a public Route 53 zone in the same account (`route53_zone_name`): the module validates the certificate there and writes the alias records.
3. With `sender_address` the module makes `domain_name` an SES identity (`ses.tf`, unless `ses_identity = false`): Easy DKIM, a MAIL FROM domain `mail.<domain_name>` and DMARC, in the same zone. While the SES account of the region is in the sandbox, mails reach only verified addresses.
4. Sign in with the temporary password Cognito mails to `admin_email`. Invite the others in Settings → Users.
5. To fill in what came before, use Settings → Load from S3.

### Sign-in through AWS SSO

Optional, with a domain. IAM Identity Center makes SAML applications in the console only:

1. IAM Identity Center → Applications → Add application → I have an application I want to set up → SAML 2.0.
2. Application start URL `https://<domain_name>/?login=sso`; Application ACS URL — the output `sso_acs_url` (`https://<sso_domain_name>/saml2/idpresponse`), Application SAML audience — the output `sso_audience`.
3. Attribute mappings: `Subject` → `${user:email}` (format `emailAddress`), and `email` → `${user:email}` (format `unspecified`).
4. The URL of "IAM Identity Center SAML metadata file" goes into `sso_metadata_url`, the sign-in domain (such as `auth.aws.example.com`, in the same zone) into `sso_domain_name`, the groups whose members are administrators into `sso_admin_groups`. Assign the application to the groups who may sign in, and apply.

### The demo

[`demo/`](demo) is the root module of the public demo, and it does **not** deploy the module: only a private bucket and a CloudFront distribution (`demo/site.tf`) at its CloudFront address. It serves `web/` as it is, with two changes: `index.html` loads `demo/web/kit.js` and `demo/web/api.js` in place of the Cognito library, and `config.js` carries the examples. `kit.js`, the same in every `*-serverless` module, stands in for the sign-in, answers `/api` and keeps the changes in the browser; `api.js` holds the rules of this API. **A change of the API that the page relies on goes into `demo/web/api.js` too.** No Lambda, API Gateway, Cognito or DynamoDB.

The demo used to be the module itself. `demo/moved.tf` keeps its bucket and distribution, and so its address; the rest is destroyed. The CI refuses a plan that destroys a data bucket, the table or the user pool, so the first apply after this change is done by hand ([From a workstation](#from-a-workstation)).

The module keeps the input `demo` for anyone who wants a public demo with a server; nothing resets its data.

## Deploy

### What you need

1. An S3 bucket for Terraform state (the S3 backend with the native lockfile, Terraform 1.10+).
2. The GitHub OIDC provider in the AWS account and a role for this repository that trusts only jobs of the GitHub environment `demo`. Its permissions: everything named with the `name` prefix (`s3:*` on `arn:aws:s3:::account-serverless-*`, the table, functions, roles with `iam:PassRole`, log groups, SSM parameters, EventBridge rules, EventBridge Scheduler schedules and schedule groups), API Gateway, Cognito and CloudFront (their ids are generated), log delivery for API access logs, and the state objects under the state key prefix. The demo needs no SES, ACM, Route 53, Budgets or access to the buckets of the account; production adds them.
3. In the GitHub repository: the environment `demo`, and the variables `AWS_ROLE_ARN` (the role) and `TF_STATE_BUCKET` (the state bucket). There are no secrets. Optionally `ACCESS_LOGS_BUCKET`: the CI passes it as `access_logs_bucket`, and the CloudFront access logs of the site go there (see [Access logs](#access-logs)); the role then also needs log delivery in `us-east-1` (`logs:PutDeliverySource`, `PutDeliveryDestination`, `CreateDelivery` and their `Get`/`Delete`/`Describe` on names with the prefix) and `s3:GetBucketPolicy` on that bucket.

### GitHub Actions

[`.github/workflows/terraform.yml`](.github/workflows/terraform.yml) only calls the shared workflow of [Tozapid/demo-ci-cd-skeleton](https://github.com/Tozapid/demo-ci-cd-skeleton), with `working_directory: demo`:

- every push and pull request: `terraform fmt` and `terraform validate` of `demo/` and, through `tests/module/`, of the module; the Lambda tests; the page's syntax check;
- pull requests from this repository: `terraform plan` in the environment `demo`;
- a preview of a pull request, by hand: Run workflow with `preview` = its number deploys its last push once more as `account-serverless-pr<number>`, with its own state, and comments the address on it; it is destroyed when the pull request is merged or closed, by hand (`destroy`), or by the daily sweep, which also takes those not deployed for a week;
- a push to `main` or a manual run: plan and apply in the environment `demo`. The job stops if the plan would destroy or replace a bucket, the table or the user pool;
- after `main` is deployed: the tag and the GitHub release of the newest `CHANGELOG.md` entry, once. Every version is a tag the sites pin the module to.

The jobs get AWS credentials from GitHub's OIDC token: no AWS key is stored anywhere.

### Versions and releases

Every entry of [`CHANGELOG.md`](CHANGELOG.md) starts with its version, optionally followed by a date or a title (`## v0.2.0`, `## v0.2.0 — 2026-11-01`), with the changes under `### Added`, `### Changed`, `### Fixed` and `### Security`, newest first. A site takes its version from the newest entry of the module it runs, and the release job makes it a tag and a GitHub release. A change that a site has to take over is a new entry, and so a new tag. Settings → Version reads the releases of `releases_repository` and shows those after the version of the site.

### From a workstation

```bash
cd demo
terraform init \
  -backend-config="bucket=<state bucket>" \
  -backend-config="key=terraform-aws-account-serverless/terraform.tfstate" \
  -backend-config="region=eu-central-1"
terraform apply
```

## API

The page and the API are one: `/api/*` with the Cognito token of the user.

| Path | What it does |
| --- | --- |
| `GET /api/me`, `PUT /api/me/prefs` | The user, the rules, the mails they want |
| `GET /api/overview` | The month, the month before, budgets, findings of the week, 14 days of CloudTrail |
| `GET /api/costs`, `GET /api/costs/<YYYY-MM>` | The months; the sums of one |
| `GET /api/budgets` | The budgets |
| `GET /api/trail/days?from=&to=` | The counters of up to 92 days |
| `GET /api/trail/events?day=` or `?from=&to=`, `&cursor=&errors=1&writes=1&alerts=1&q=&principal=&source=&name=&region=&ip=&error=` | The events of a day or a period, filtered, each with what the rules found in it |
| `GET /api/trail/summary?from=&to=&start=&end=` with the same filter | What the filter keeps, by day, and the lists of the period |
| `GET /api/trail/events/<day>/<id>` | One event with its request |
| `GET /api/recommendations` | The recommendations of Cost Optimization Hub |
| `GET /api/costs/summary?from=&to=&q=&service=&region=&project=&kind=&usage=` | Up to 366 days of the costs as the filter keeps them (`/api/costs/<YYYY-MM>/summary` for a month) |
| `GET /api/traffic`, `GET /api/traffic/days?source=&from=&to=`, `GET /api/traffic/day?source=&day=` or `&from=&to=` | The sources of the access logs; the totals of up to 92 days; the lists of a day or a period |
| `GET /api/traffic/summary?source=&from=&to=&start=&end=&errors=1&q=` and any of `path`, `status`, `method`, `ip`, `country`, `agent`, `referrer`, `result`, `requester`, `error`, `hour` | What the filter keeps, by day, and the lists of the period |
| `GET /api/findings?cursor=&severity=&rule=`, `PATCH /api/findings`, `POST /api/findings/ack` | The findings; acknowledge one, or all the open ones of a rule or a severity (administrators) |
| `GET /api/rules`, `PUT /api/admin/settings` | The rules; their settings (administrators) |
| `POST /api/admin/refresh` | Read the latest reports and the budgets again |
| `GET`, `POST`, `DELETE /api/admin/backfill` | Load from S3 |
| `GET`, `POST`, `PUT`, `DELETE /api/admin/users` | The users |

## Backups

With `site_backup = true` (production; the demo shows the section with made-up backups) the module backs up the whole site to a bucket of its own, `<name>-backups-<account>` (`site-backup.tf`, encrypted with the AWS managed key `aws/s3`):

- the DynamoDB table, every item as DynamoDB JSON;
- the Cognito users with their attributes, groups and two-factor state, and the groups (Cognito gives no passwords and no authenticator secrets);
- the SSM parameters under `/<name>/`, those of the module and those put by hand, with their SecureString values.

Every backup is full: one archive, `backups/<name>-<version>-<id>.tar.gz` (the id is the UTC time it started, such as `20261215T030000Z`), with `table.jsonl`, `users.json`, `ssm.json` and `manifest.json`. It does not depend on any other backup: any one can be deleted or put back alone. Settings → Backups downloads it, and `tar -xzf` opens it. The state of each backup is in `state/<id>.json`; a long one goes up in parts over several invocations of the function. The incremental backups of the earlier versions (`backups/<id>/` and `blobs/`) are deleted after the first full one.

The function `<name>-site-backup` (`lambda/site_backup.py`, the same in every module of this family) runs on the EventBridge Scheduler schedule `<name>-site-backup`, every day at 03:00 UTC at first. Administrators change it in Settings → Backups: on or off, every few hours, every day, every week or every month, the time and the time zone, and how many backups to keep: the newest of each of the last days, weeks and months that have one (3, 3 and 3 at first, about three months back), and with backups every few hours of the last hours too; only periods no shorter than the backups count, so backups every week keep weeks and months, every month months. The function rewrites the schedule, and Terraform leaves its time alone. After each backup it deletes those no rule keeps (one backup often counts as a day, a week and a month at once), and a failed one once a newer backup is done or after 7 days. The section lists the backups with their state and size, takes one at once ("Back up now"), downloads one and deletes one.

Each backup names the version of the module it was made by (the column Version of the section, `version` in `manifest.json`): put it back into that version or a newer one, whose code reads the older records. A backup is put back by hand, from the bucket or from a downloaded archive, with [`scripts/restore_backup.py`](scripts/restore_backup.py) (Python 3 with boto3, the credentials of an administrator of the account). It restores only what it is told to:

```bash
scripts/restore_backup.py --bucket <name>-backups-<account> --list
scripts/restore_backup.py --bucket <name>-backups-<account> --backup latest --dry-run \
  --table <name> --wipe --ssm --pool <user pool id>
scripts/restore_backup.py --archive <name>-<version>-<id>.tar.gz --dry-run --table <name>
```

`--table` writes the items over those of the same key (`--wipe` first deletes those the backup does not have), `--ssm` overwrites the parameters, `--pool` makes the users and groups that are missing (Cognito mails them a temporary password; `--suppress-invitations` does not) and leaves existing users alone. A restored user signs in with a new password and pairs the authenticator again.

The bucket costs what it stores: the table and the users are kilobytes to megabytes. A daily backup is a few seconds of Lambda.

## Access logs

Off by default. With `access_logs_bucket` set (the repository variable `ACCESS_LOGS_BUCKET` in CI), `access-logs.tf` turns on the standard logs (v2) of CloudFront: CloudWatch delivers a gzipped JSON line per request from `us-east-1` to `cloudfront/<name>/<yyyy>/<MM>/<dd>/` of that bucket, at no charge for the delivery to S3. A line holds the date and time, the address and country of the viewer, the method, path, status, bytes, time taken, referrer, user agent, cache result and host.

The bucket is yours, in the same account: its policy has to let `delivery.logs.amazonaws.com` put objects under `cloudfront/` (and read the bucket ACL), conditioned on the account. [terraform-aws-account-serverless](https://github.com/Tozapid/terraform-aws-account-serverless) reads such a bucket and shows the traffic of each site (its own `logs_bucket`).

## Access and security

- `/api/*` takes only a Cognito token (JWT authorizer); the Lambda also wants a verified email in it, and users cannot change their email (the client writes `locale` only). Administrators are the members of the Cognito group `admins`, read from the `cognito:groups` claim of the token; for a user of AWS SSO the function puts or takes the group at every token from their groups in Identity Center.
- The function reads the reports and the logs and lists their folders, nothing else of the buckets; it reads the budgets and sends mail only from `sender_address`. It writes nothing to the account.
- Every user sees the whole account; only administrators change the rules, acknowledge findings, read S3 again and manage the users.
- The page bucket is private, read only by the distribution; responses of `/api/*` are never cached.
- The page builds its DOM itself, and its content security policy allows scripts only from itself and two pinned jsDelivr packages, with subresource integrity.

## Tests

```bash
cd lambda && python3 -m unittest discover -v -p '*_test.py'
for f in web/*.js; do node --check "$f"; done
```

The tests use no network: DynamoDB, S3, SES, Cognito, Budgets, Lambda, Identity Center and SSM are faked (`lambda/fakes.py`). The incidents of the made-up account of the demo (`seed/seed.json`) have to break the rules they are meant for.

## Cost

| Service | Test environment (demo) | Production, a small account* |
| --- | --- | --- |
| Lambda, EventBridge, API Gateway, Cognito, CloudFront | — | free allowances |
| DynamoDB on demand, S3, CloudWatch Logs | — | a few cents |
| Budgets API, Data Exports, Cost Optimization Hub | — | free |
| CloudFront standard logs (v2) to S3 | free | free delivery |
| CloudTrail Insights | — | $0.35 per 100,000 events analysed, a few cents |
| SES | — | $0.10 per 1,000 messages |
| **Total** | **under $0.01 a month** | **under $1 a month** |

\* A few hundred CloudTrail log files a day and a handful of users. The trail itself (the first copy of the management events is free) and S3 storage of the logs and reports are the account's. A WAF web ACL is left out on purpose: it alone would cost about $5–6 a month. Prices change; check the AWS pricing pages for your region.

## Repository

| Path | What it is |
| --- | --- |
| `lambda.tf`, `iam.tf`, `lambda/app.py` | The function of the API, the reports, the daily job and the mails, its permissions; the API and the users |
| `lambda/costs.py` | The Cost and Usage Report, the budgets, the findings of the costs |
| `lambda/trail.py`, `lambda/combos.py` | CloudTrail log files: counters, events, what has been seen; the combinations behind the filters |
| `lambda/rules.py` | The rules of the findings |
| `lambda/backfill.py` | Load from S3 |
| `lambda/mail.py` | The alerts and the daily digest |
| `lambda/sso.py`, `sso.tf` | Sign-in through AWS SSO |
| `lambda/common.py` | The table, the AWS clients, the findings, the settings |
| `apigateway.tf`, `cognito.tf` | The API and the users |
| `dynamodb.tf`, `s3.tf` | The table, the page bucket |
| `cloudfront.tf`, `dns.tf`, `frontend.tf`, `web/` | The distribution, the domain, the page, its charts (`charts.js`) and translations (`i18n.js`) |
| `ses.tf` | The SES identity of `domain_name` (production with `sender_address`) |
| `seed/seed.json` | The examples of the static demo |
| `main.tf`, `terraform.tf`, `variables.tf`, `outputs.tf` | The module: its providers (`aws`, `aws.global`), inputs and outputs |
| `demo/` | The public demo: static files, with `demo/web/` in place of the API |
| `tests/module/` | A call of the module for `terraform validate` in the CI |
| `examples/production/` | A starting point for production |

## Limitations

- One account: the trail of an organization (`AWSLogs/<org id>/<account>/…`) and the reports of several accounts are not split by account.
- Management events only: the rules look at management events, and data events (S3 objects, Lambda invocations) make a trail cost money.
- The day of a cost report is the start of its usage in UTC; the report of the last day or two keeps changing.
- Two-factor authentication is TOTP only; a lost authenticator is reset by an administrator or in the Cognito console.

## License

[MIT](LICENSE)
