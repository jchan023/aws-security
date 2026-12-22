#!/usr/bin/env bash
# Flags data stores without backups or retention: RDS instances/clusters with
# short or no automated backups, DynamoDB tables without point-in-time recovery,
# and S3 buckets without versioning.
# Compliance: SOC 2 availability / backup criteria (A1.2) · NIST 800-53 CP-9
# (System Backup), CP-6 (Alternate Storage Site), SI-12 (Information Retention).
# MIN_BACKUP_DAYS (default 7) is the shortest acceptable RDS retention.
# Set S3_VERSIONING_REQUIRED=0 to skip the S3 versioning check (log buckets
# often intentionally aren't versioned - use accepted-findings.json instead if
# you only want to silence a few).
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib.sh"

MIN_BACKUP_DAYS="${MIN_BACKUP_DAYS:-7}"
echo "=== Backup and Retention Audit (SOC 2 A1.2 · NIST CP-9) ==="
found=0

regions="$(aws ec2 describe-regions --query 'Regions[].RegionName' --output text)"

for region in $regions; do
  # Standalone instances only: read replicas legitimately have 0, and Aurora
  # members inherit retention from their cluster (checked below).
  rows="$(aws rds describe-db-instances --region "$region" \
    --query "DBInstances[?BackupRetentionPeriod<\`$MIN_BACKUP_DAYS\` && ReadReplicaSourceDBInstanceIdentifier==\`null\` && DBClusterIdentifier==\`null\`].[DBInstanceIdentifier,BackupRetentionPeriod]" \
    --output text 2>/dev/null)"
  while IFS=$'\t' read -r id days; do
    [[ -z "$id" ]] && continue
    echo "ISSUE [$region]: RDS instance '$id' automated backup retention is $days day(s) (minimum $MIN_BACKUP_DAYS)"
    found=1
  done <<< "$rows"

  rows="$(aws rds describe-db-clusters --region "$region" \
    --query "DBClusters[?BackupRetentionPeriod<\`$MIN_BACKUP_DAYS\`].[DBClusterIdentifier,BackupRetentionPeriod]" \
    --output text 2>/dev/null)"
  while IFS=$'\t' read -r id days; do
    [[ -z "$id" ]] && continue
    echo "ISSUE [$region]: RDS/Aurora cluster '$id' automated backup retention is $days day(s) (minimum $MIN_BACKUP_DAYS)"
    found=1
  done <<< "$rows"

  for table in $(aws dynamodb list-tables --region "$region" --query 'TableNames[]' --output text 2>/dev/null); do
    pitr="$(aws dynamodb describe-continuous-backups --region "$region" --table-name "$table" \
      --query 'ContinuousBackupsDescription.PointInTimeRecoveryDescription.PointInTimeRecoveryStatus' \
      --output text 2>/dev/null)"
    if [[ -n "$pitr" && "$pitr" != "ENABLED" ]]; then
      echo "ISSUE [$region]: DynamoDB table '$table' has point-in-time recovery disabled"
      found=1
    fi
  done
done

if [[ "${S3_VERSIONING_REQUIRED:-1}" == "1" ]]; then
  for bucket in $(aws s3api list-buckets --query 'Buckets[].Name' --output text 2>/dev/null); do
    status="$(aws s3api get-bucket-versioning --bucket "$bucket" --query 'Status' --output text 2>/dev/null)"
    # An unset status prints "None"; a bucket we couldn't read prints nothing.
    if [[ "$status" == "None" || "$status" == "Suspended" ]]; then
      echo "ISSUE: S3 bucket '$bucket' versioning is not enabled (status: $status)"
      found=1
    fi
  done
fi

if [[ "$found" -eq 0 ]]; then
  echo "No issues found: RDS backups, DynamoDB recovery and S3 versioning all meet the baseline."
fi
