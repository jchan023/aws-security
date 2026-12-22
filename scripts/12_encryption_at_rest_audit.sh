#!/usr/bin/env bash
# Flags data stores that are not encrypted at rest: EBS volumes and snapshots,
# RDS instances and Aurora clusters, EFS file systems, and S3 buckets with no
# default encryption.
# Compliance: SOC 2 "Data encryption utilized" (CC6.1) · NIST 800-53 SC-28.
# Set STRICT_S3_KMS=1 to also require SSE-KMS (not just SSE-S3) on S3 buckets.
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib.sh"

echo "=== Encryption at Rest Audit (SOC 2 CC6.1 · NIST SC-28) ==="
found=0

regions="$(aws ec2 describe-regions --query 'Regions[].RegionName' --output text)"

for region in $regions; do
  vols="$(aws ec2 describe-volumes --region "$region" \
    --query 'Volumes[?Encrypted==`false`].[VolumeId,State]' --output text 2>/dev/null)"
  while IFS=$'\t' read -r id state; do
    [[ -z "$id" ]] && continue
    echo "ISSUE [$region]: EBS volume '$id' ($state) is not encrypted"
    found=1
  done <<< "$vols"

  snaps="$(aws ec2 describe-snapshots --region "$region" --owner-ids self \
    --query 'Snapshots[?Encrypted==`false`].SnapshotId' --output text 2>/dev/null)"
  n="$(echo "$snaps" | wc -w | tr -d ' ')"
  if [[ "$n" -gt 0 ]]; then
    sample="$(echo "$snaps" | tr '\t' '\n' | head -3 | paste -sd, - | sed 's/,/, /g')"
    echo "ISSUE [$region]: $n EBS snapshot(s) owned by this account are not encrypted (e.g. $sample)"
    found=1
  fi

  for db in $(aws rds describe-db-instances --region "$region" \
      --query 'DBInstances[?StorageEncrypted==`false`].DBInstanceIdentifier' --output text 2>/dev/null); do
    echo "ISSUE [$region]: RDS instance '$db' storage is not encrypted"
    found=1
  done
  for cl in $(aws rds describe-db-clusters --region "$region" \
      --query 'DBClusters[?StorageEncrypted==`false`].DBClusterIdentifier' --output text 2>/dev/null); do
    echo "ISSUE [$region]: RDS/Aurora cluster '$cl' storage is not encrypted"
    found=1
  done
  for fs in $(aws efs describe-file-systems --region "$region" \
      --query 'FileSystems[?Encrypted==`false`].FileSystemId' --output text 2>/dev/null); do
    echo "ISSUE [$region]: EFS file system '$fs' is not encrypted"
    found=1
  done
done

# S3 is global; since Jan 2023 new buckets get SSE-S3 by default, so a missing
# default-encryption config only shows up on older buckets.
for bucket in $(aws s3api list-buckets --query 'Buckets[].Name' --output text 2>/dev/null); do
  out="$(aws s3api get-bucket-encryption --bucket "$bucket" \
    --query 'ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault.SSEAlgorithm' \
    --output text 2>&1)"
  if echo "$out" | grep -q 'ServerSideEncryptionConfigurationNotFoundError'; then
    echo "ISSUE: S3 bucket '$bucket' has no default encryption configured"
    found=1
  elif [[ "${STRICT_S3_KMS:-0}" == "1" && "$out" == "AES256" ]]; then
    echo "ISSUE: S3 bucket '$bucket' uses SSE-S3 (AES256), not SSE-KMS"
    found=1
  fi
done

if [[ "$found" -eq 0 ]]; then
  echo "No issues found: all EBS, RDS, EFS and S3 storage checked is encrypted at rest."
fi
