# Compliance mapping: SOC 2 and NIST 800-53

Which framework controls each audit script gives evidence for. Use it when a
finding needs to be tied to a SOC 2 or NIST 800-53 requirement, or when
deciding which check is missing for a control.

**How to read the columns**
- **Vanta control** is the control name that Vanta's standard cloud tests map to
  for the equivalent check. A blank means no equivalent was compared.
- **NIST 800-53** (Rev. 5) and **SOC 2** criteria IDs are the commonly used
  mappings for each check. They are a starting point: confirm them against your
  auditor's control matrix or the control mappings in your compliance tool
  before citing them as evidence.
- These scripts check configuration only. They do not replace a policy,
  process or evidence request.

## Checks 01-11 (identity, exposure, baseline)

| Script | What it checks | NIST 800-53 | SOC 2 |
|---|---|---|---|
| 01_mfa_audit | Console users without MFA | IA-2(1), IA-2(2) | CC6.1 |
| 02_access_key_age_audit | Access keys older than 90 days | IA-5, AC-2 | CC6.1, CC6.2 |
| 03_privileged_iam_audit | Admin and wildcard permissions | AC-6, AC-2 | CC6.3 |
| 04_public_s3_audit | Publicly exposed S3 buckets | AC-3, SC-7 | CC6.1, CC6.6 |
| 05_public_security_group_audit | Security groups open to the internet | SC-7, CM-7 | CC6.6 |
| 06_public_rds_audit | Public RDS instances and snapshots | SC-7, AC-3 | CC6.6 |
| 07_public_ami_snapshot_audit | Public AMIs and EBS snapshots | AC-3, SC-7 | CC6.1 |
| 08_stale_resources_audit | Inactive users and roles, idle resources | AC-2(3), CM-8 | CC6.2, CC6.3 |
| 09_cloudtrail_suspicious_audit | Suspicious API activity | AU-6, SI-4 | CC7.2, CC7.3 |
| 10_securityhub_guardduty_audit | Security Hub and GuardDuty findings | SI-4, RA-5, IR-4 | CC7.1, CC7.2 |
| 11_account_baseline_audit | Password policy, S3 block, EBS default encryption, CloudTrail, Config | IA-5(1), SC-28, AU-2, AU-12, CM-6 | CC6.1, CC7.1, CC8.1 |

## Checks 12-17 (added to close gaps against Vanta's cloud tests)

| Script | What it checks | Vanta control (verified) | NIST 800-53 | SOC 2 |
|---|---|---|---|---|
| 12_encryption_at_rest_audit | EBS, snapshots, RDS, EFS, S3 default encryption | Data encryption utilized (SOC 2); Protection of Information at Rest, and its Cryptographic Protection enhancement (NIST) | SC-28, SC-28(1) | CC6.1 |
| 13_backup_retention_audit | RDS backup retention, DynamoDB PITR, S3 versioning | System Backup; System Recovery and Reconstitution; Information Management and Retention; Alternate Storage Site (NIST) | CP-9, CP-10, CP-6, SI-12 | A1.2 |
| 14_cloudwatch_alarms_audit | CPU, RDS storage/memory, SQS age alarms | Infrastructure performance monitored (SOC 2); System Monitoring, Continuous Monitoring (NIST) | SI-4, CA-7 | CC7.1, CC7.2 |
| 15_tls_certificate_audit | LB TLS policy and HTTP listeners, ACM expiry, CloudFront TLS | Data transmission encrypted (SOC 2); Transmission Confidentiality and Integrity, Session Authenticity (NIST) | SC-8, SC-8(1), SC-23 | CC6.7 |
| 16_eks_audit | EKS endpoint exposure, control plane logging, secrets encryption | Log management utilized (SOC 2); Audit Record Generation, Event Logging (NIST) | AU-2, AU-12, SC-7, SC-28 | CC6.1, CC7.2 |
| 17_inventory_tags_audit | Owner tag on EC2, RDS, EKS, S3 | Production inventory maintained (SOC 2); System Component Inventory (NIST) | CM-8 | CC6.1 |

## Not covered yet

- **Vulnerability scanning of AWS workloads** (NIST RA-5, SOC 2 CC7.1). The
  scripts only read GuardDuty and Security Hub findings; they do not scan
  workloads for vulnerabilities. Pair them with Amazon Inspector or a third-party
  scanner.
- **Log sink protection:** who can read or change the CloudTrail bucket, and
  retention on it (NIST AU-9, AU-11).
- **Throughput alarms for DynamoDB and other NoSQL stores**, which Vanta's GCP
  tests include.
- **User-data classification tags** (for example a contains-user-data tag).
- **AWS Backup plans** and restore testing.
- **Compliance platform evidence:** these scripts are an independent check. Results
  only reach a compliance platform if you connect the AWS accounts to it.
