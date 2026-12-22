# AWS Security Posture Report
**Run Date:** YYYY-MM-DD

## Summary
One short paragraph for leadership: the urgent problems first (public exposure, then identity), then the guardrails missing everywhere, then anything not covered. Plain sentences, no bold labels.

## Scope and Coverage
| Metric | Value |
|---|---|
| AWS accounts audited | N of M known: list the accounts. Name every account NOT audited and why, so coverage is never overstated. |
| Checks per account | 11 (identity, public exposure, stale resources, CloudTrail, GuardDuty/Security Hub, account baseline) |
| Raw findings | total (largest account) |
| Regions | Resource checks: regions scanned · Setting checks: regions scanned |

## Findings by Risk
Severity is a proposed rating to review, not an AWS-assigned score. Low and informational items are left out.

| Severity | Finding groups | Where |
|---|---|---|
| Critical | e.g. buckets that allow public write | accounts / counts |
| High | e.g. active access keys older than 90 days | accounts / counts |
| Medium | e.g. no password policy, no AWS Config | accounts / counts |

## Identity Hygiene
| Check | Result |
|---|---|
| Console users without MFA | count (accounts) |
| Access keys older than 90 days | count across accounts (active / inactive) |
| Roles never assumed or unused 90+ days | per account |
| Direct-admin IAM users | count |
| CloudTrail | present, multi-region, logging, log validation on? |

## Cleanup Backlog (not rated)
- **Account:** stopped instances, unattached volumes, idle public IPs.

## Cleanup Cost Impact
Monthly and yearly figures per cleanup phase, checked against Cost Explorer for the same month. State what is not counted.

| Phase | Per month | Per year |
|---|---|---|
| 1 | $ | $ |

## Run Notes
- **Ownership of findings:** note that findings were or were not reviewed with account owners; some accounts may be test environments where exposure is intentional.
- **Known script issues:** anything that affected raw output and how it was verified.

## Recommended next moves
- **Action first** — what, where, and why it comes first.
