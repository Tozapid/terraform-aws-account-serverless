# Changelog

## v0.11.0

### Changed

- The public demo is static files on S3 and CloudFront (`demo/`): the page of `web/`, with the answers of the API made in the visitor's browser (`demo/web/`). It no longer deploys the module.

### Removed

- The reset of the demo: the function `<name>-reset`, its schedule, roles, log group and SSM parameter, and the input `reset_delay_hours`. A site that sets `reset_delay_hours` takes the line out; one that does not has nothing to do.

### Fixed

- The bars of the shares in the lists and of the budgets were always empty: the Content-Security-Policy of the page refused their width.

## v0.10.0

### Changed

- Every backup is full: one archive, `backups/<name>-<version>-<date>.tar.gz`, that holds the table, the users, the parameters and `manifest.json`, whatever the other backups hold. Before, a backup was a folder of separate objects, `backups/<id>/`. The archive goes up in parts (S3 multipart upload), over several invocations of the function for a big site; its state is in `state/<id>.json`. The column of the size in Settings → Backups is now the size of the archive.
- `scripts/restore_backup.py` reads the archive, from the bucket (`--backup`) or a downloaded copy (`--archive`).
- The function gets `SITE_NAME` for the name of the archive, and `s3:AbortMultipartUpload` on the backup bucket in place of the tagging permissions it no longer needs.
- The first backup after the upgrade deletes the incremental backups of the earlier versions; nothing to do by hand. The bucket then holds one archive for each backup kept.
- Settings → Backups lists the backups in two lines each, when and how, then what it holds and its size, with the buttons on the right (under it on a narrow screen), in place of a table too wide for the dialog.
- Backups are kept grandfather-father-son: after each backup stays the newest of each of the last 3 days, 3 weeks and 3 months that have one (and, with backups every few hours, of the last 3 hours), the rest is deleted; only periods no shorter than the backups count (every week: weeks and months; every month: months). Settings → Backups sets the numbers, 0 to 100 each, and offers only those periods, and shows in the list what each backup is kept as. The settings Keep, days and Keep at least are gone (`retention_days` and `keep_min` in `settings.json` are ignored). A failed backup goes once a newer one is done, or after 7 days.

### Added

- Settings → Backups downloads a backup: a link to its archive in S3, valid for an hour.

## v0.9.0

### Added

- A loading indicator (`web/loading.js`, `web/loading.css`, the same in every `*-serverless` module). A site nobody has opened for a while answers slowly, a cold start of the Lambda functions and Cognito, and the page looked stuck for those seconds: now a spinner holds the page until it starts, a bar runs along the top while a request to the API or to Cognito takes longer than 0.3 s, and after 2.5 s a note says the server is waking up (in the language of the page). A quick request shows nothing; with reduced motion the bar pulses instead of running.

## v0.8.0

### Added

- `site_backup`: backups of the whole site to a bucket of the module, `<name>-backups-<account>` (`site-backup.tf`, `lambda/site_backup.py`): the table, the Cognito users and groups, the files and the SSM parameters under `/<name>/`. Administrators set how often, when and how long to keep them in Settings → Backups, take one at once and delete one; each backup names the version of the module that made it; `scripts/restore_backup.py` puts a backup back (README, Backups). Off by default; the demo shows the section turned off.

## v0.7.0

### Changed

- The daily job runs on a schedule of EventBridge Scheduler (`schedules.tf`: the group `<name>`, the role `<name>-scheduler`) instead of a scheduled EventBridge rule, which AWS now calls legacy. The next apply deletes the rule `<name>-daily` and makes a schedule of the same name. The rules that match the new files in the buckets stay EventBridge rules. A deploy role needs `scheduler:*Schedule*` on `schedule/<name>*` and `schedule-group/<name>*` (see README).

### Added

- `digest_schedule_timezone`: the time zone of `digest_schedule`, such as `Europe/Berlin`, so that the digest keeps its hour across daylight saving time. `UTC` by default, as before.

## v0.6.1

### Security

- The certificate of `domain_name` is ECDSA P-256 (`EC_prime256v1`) instead of RSA 2048: the next apply makes a new one and moves CloudFront to it.
- The security policy of a custom domain is `TLSv1.2_2025` instead of `TLSv1.2_2021`: it drops the SHA-224 signature schemes and the CHACHA20 ciphers, and keeps TLS 1.3 with its post-quantum key exchange.

## v0.6.0

### Added

- Findings: a menu of the types (rules) next to the severities, and for administrators "Acknowledge all" — every open finding of the type, of the severity or all of them, those not loaded yet too (`POST /api/findings/ack`); the dialog of a finding acknowledges all of its type.
- A period instead of a day or a month, in CloudTrail, the traffic and the costs: the last 1, 7, 30 or 90 days (7, 30, 90 or 365 and a month of the reports for the costs), any first and last day up to 92 days (366 for the costs), and arrows that move it by its length; the address keeps it (`#trail/2026-10-01..2026-10-17`, `#costs/2026-10`). The tiles and lists count the period, the events of CloudTrail are those of its days (`/api/trail/events?from=&to=`), the costs are summed over its days, across months too (`/api/costs/summary?from=&to=`).
- A drag over a chart of days picks the days it went over as the period, a click one day; the chart marks the period and shows at least 14 days, so that the days around it can be picked too. The charts of the overview open the costs or CloudTrail of the days picked.
- Traffic: filters as in CloudTrail — a text, errors only (4xx, 5xx), and a click on a path, status, address, country or any value of a list; the tiles, lists and chart count what the filter keeps. Each log file also counts its requests by combination (`/api/traffic/summary`); the rarest of a busy day keep only their status, method, country, cache result, error code and hour. Logs read before this version have no combinations.
- Costs: filters as in CloudTrail — a text and a click on a service, project, region, line type or usage type; the tiles, chart and lists count the lines of the report the filter keeps (`/api/costs/<month>/summary`). A month read before this version has none until "Refresh" or a load from S3 reads it again.
- CloudTrail: an event a rule found (an alert) has the badges of its findings before its name and a mark at the left of its row; a click on a badge opens the finding, an acknowledged one is struck through, and the dialog of the event lists them. "Only with findings" keeps those events in the list (`/api/trail/events?alerts=1`). The findings already point at their events, so the events read before this version are marked too.
- CloudTrail: "no error" under the error codes, the calls that worked, a click away like a code (`error=(none)` of `/api/trail/events` and `/api/trail/summary`).
- Settings → Rules, and "What the rules look for": an (i) after each rule says what exactly it looks for — the calls and their parameters, the thresholds and the expected regions.

### Changed

- Settings: the password and two-factor authentication share one tab, "Password and 2FA".

## v0.5.2

### Changed

- The module is in the Terraform Registry as `Tozapid/account-serverless/aws`, and the repository is renamed to `terraform-aws-account-serverless`, the name the Registry takes. A site takes the module as `source = "Tozapid/account-serverless/aws"` with `version = "X.Y.Z"` instead of `git::…?ref=vX.Y.Z`; the old address of the repository still redirects, so a site on a git source keeps working.
- `releases_repository` defaults to `Tozapid/terraform-aws-account-serverless`, and the link to the source on the page goes there.

## v0.5.1

### Fixed

- The release of a version is the tag `v0.5.1`, as the entry of this changelog writes it; the latest releases before it went out as tags without the `v`, such as `0.5.0`, and stay so. Settings → Version lists the releases of both kinds.
- The reset of the demo failed all December: the forecast of the budgets took the length of the month from the next month, and in December that was month 13 instead of January of the next year. The months now go over the end of the year both ways.

## v0.5.0

### Changed

- The functions run on Python 3.15 with lazy imports (PEP 810, `PYTHON_LAZY_IMPORTS=all`): a module loads when it is first used, so a cold start skips what the request does not need.

## v0.4.0

### Changed

- The demo is reset six hours after the first change instead of every hour, and not at all while nobody changes anything: most hours of a demo cost nothing now. The first change through the API (any request but a read that succeeds) makes a one-off schedule `<name>-reset` of EventBridge Scheduler, which calls the reset function `reset_delay_hours` later with the role `<name>-reset-scheduler` and then deletes itself; while it waits, further changes make none. The EventBridge rule of the hourly reset is gone. `reset_schedule` became `reset_delay_hours`, a number of hours (`0`, the default, no reset; `6` in the demo).
- The sign-in page of the demo says when it goes back to the start: six hours after a change.
- Without changes the made-up account is not reset either, so it does not take on the records of a new hour or a new day until a visitor changes something; the reset after a change brings it up to that hour, or makes it again on a new day.

## v0.3.1

### Removed

- `demo/moved.tf`: the state of the demo already keeps its resources under `module.account`. A site that still has the resources at the top of its state moves them in its own root module before taking this version.

## v0.3.0

### Changed

- The repository is a Terraform module: the root makes no providers and no backend (the caller passes `aws` and `aws.global`), and a site is a module call pinned to a release tag, `git::https://github.com/Tozapid/account-serverless-aws.git?ref=vX.Y.Z`; a newer version of a site is a newer `ref`. The public demo is a call of the module in `demo/`, which the CI deploys (`working_directory: demo`); `demo/moved.tf` moves its resources under `module.account` in the state. The defaults are those of a production site (`demo = false`, no reset); `name` and `admin_email` have none. New inputs: `ses_identity` (false when the caller manages the SES identity of the domain) and `totp_issuer` (the name in an authenticator app, "AWS account demo" in the demo). The region comes from the provider, the tags from its `default_tags`; the zips of the functions are built in `.build/` of the root module. `examples/production.tfvars` became `examples/production/main.tf`.
- On an iPhone the page no longer zooms in on a tap into a field: fields on touch screens are 16px (Safari zooms into smaller text), and the text size does not change on rotation. A dialog is as high as the visible screen (`100dvh`), not as the screen behind the bars of the browser.

## v0.2.0

### Added

- Traffic: the access logs of the sites and buckets of the account from a bucket (`logs_bucket`): the CloudFront standard logs (v2) under `cloudfront/<site>/` and S3 server access logs under `s3/`, read as they arrive. Per source and day: requests, data sent, client and server errors, cache hits, average time, and the busiest paths or keys, addresses, countries, clients, referrers, methods or operations, requesters and error codes; a chart of 14 days. The demo shows two made-up sites and a bucket.
- Cost Optimization Hub: the recommendations of its Data Export (`coh_prefix` in `reports_bucket`) in a table under Costs, with the monthly savings, the effort and whether a restart is needed; one that saves at least `savings_min_usd` a month is a finding (savings).
- CloudTrail Insights: an unusual rate of write calls or of API errors is a finding (insight), with the baseline, the rate seen, the duration and who made the most calls.
- CloudFront access logs, optional: with `access_logs_bucket` set, the standard logs (v2) of the distribution go to that bucket under `cloudfront/<name>/` as JSON lines, for the Traffic page of this or another overview to read. The CI passes the repository variable `ACCESS_LOGS_BUCKET`; unset, there are none.

### Changed

- Load from S3 takes up to 1830 days at once.

## v0.1.0

### Added

- An overview of an AWS account, serverless on AWS: sign-in with Cognito, optional two-factor authentication, users and administrators, English, Russian, French and Italian.
- Costs from the Cost and Usage Report 2.0: a Data Export to S3, read when its manifest arrives; by day (a chart split by service), service, project (a cost allocation tag), region, line type and usage type; the forecast of the month.
- Budgets from the Budgets API: actual, forecast and limit.
- CloudTrail: every log file read when it arrives; counters by day, the changes, errors and sign-ins with the details of the request; a click on a principal, service, change, error code or region in the lists of a day, or on a value in the table of events, filters by it, the values add up, and the tiles, lists and chart count what the filter keeps, reads included.
- Findings: the root user, sign-in without MFA, CloudTrail and security services changed or turned off, IAM credentials and administrator rights, public access, KMS keys, open ports, unexpected regions, new principals and sign-in addresses, bursts of denied calls, budgets, cost spikes and new paid services. Administrators turn rules off, set the expected regions and the ignored principals, and acknowledge findings.
- Mails through SES: critical findings at once, a daily digest, in the language of the user's page.
- Load from S3: administrators read any days of the CloudTrail logs and the cost reports of their months again, kept for as long as they say, with nothing counted twice and no findings or mails.
- Sign-in through AWS SSO, optional: IAM Identity Center as a SAML identity provider of the user pool, administrators by their groups.
- Charts: a click on the legend hides or shows a series, a double click shows it alone.
- A public demo on the CloudFront address: a made-up account made by the code that reads a real one, made again every day and kept up every hour.
