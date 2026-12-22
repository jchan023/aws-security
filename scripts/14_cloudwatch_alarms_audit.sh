#!/usr/bin/env bash
# Flags production resources with no CloudWatch alarm on key health metrics:
# running EC2 instances (CPU), RDS instances (CPU, free storage, freeable
# memory) and SQS queues (age of oldest message).
# Compliance: SOC 2 "Infrastructure performance monitored" (CC7.1, CC7.2) ·
# NIST 800-53 SI-4 (System Monitoring), CA-7 (Continuous Monitoring).
# Needs jq. Alarms built with metric math (no Namespace) aren't matched, and
# an EC2 instance in an Auto Scaling group counts as covered by an alarm on
# its group.
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib.sh"

echo "=== CloudWatch Alarm Coverage Audit (SOC 2 CC7.1 · NIST SI-4) ==="
if ! command -v jq >/dev/null 2>&1; then
  echo "NOTE: jq is not installed; skipping CloudWatch alarm coverage."
  exit 0
fi
found=0

regions="$(aws ec2 describe-regions --query 'Regions[].RegionName' --output text)"

# has_alarm NAMESPACE METRIC DIMENSION_NAME DIMENSION_VALUE (reads $alarms)
has_alarm() {
  jq -e --arg ns "$1" --arg m "$2" --arg dn "$3" --arg dv "$4" \
    'any(.[]; .n==$ns and .m==$m and ((.d // []) | any(.Name==$dn and .Value==$dv)))' \
    <<< "$alarms" >/dev/null 2>&1
}

for region in $regions; do
  instances="$(aws ec2 describe-instances --region "$region" \
    --filters Name=instance-state-name,Values=running \
    --query 'Reservations[].Instances[].[InstanceId,Tags[?Key==`aws:autoscaling:groupName`].Value|[0]]' \
    --output text 2>/dev/null)"
  dbs="$(aws rds describe-db-instances --region "$region" \
    --query 'DBInstances[].[DBInstanceIdentifier,DBClusterIdentifier]' --output text 2>/dev/null)"
  queues="$(aws sqs list-queues --region "$region" --query 'QueueUrls[]' --output text 2>/dev/null)"
  [[ "$queues" == "None" ]] && queues=""   # the CLI prints None when a region has no queues
  [[ -z "$instances$dbs$queues" ]] && continue

  alarms="$(aws cloudwatch describe-alarms --region "$region" \
    --query 'MetricAlarms[].{n:Namespace,m:MetricName,d:Dimensions}' --output json 2>/dev/null)"
  [[ -z "$alarms" ]] && alarms="[]"

  while IFS=$'\t' read -r id asg; do
    [[ -z "$id" ]] && continue
    [[ "$asg" == "None" ]] && asg=""
    if ! has_alarm AWS/EC2 CPUUtilization InstanceId "$id" \
       && ! { [[ -n "$asg" ]] && has_alarm AWS/EC2 CPUUtilization AutoScalingGroupName "$asg"; }; then
      echo "ISSUE [$region]: EC2 instance '$id' has no CPUUtilization alarm"
      found=1
    fi
  done <<< "$instances"

  while IFS=$'\t' read -r db cluster; do
    [[ -z "$db" ]] && continue
    [[ "$cluster" == "None" ]] && cluster=""
    metrics="CPUUtilization FreeableMemory"
    [[ -z "$cluster" ]] && metrics="$metrics FreeStorageSpace"
    for metric in $metrics; do
      if ! has_alarm AWS/RDS "$metric" DBInstanceIdentifier "$db" \
         && ! { [[ -n "$cluster" ]] && has_alarm AWS/RDS "$metric" DBClusterIdentifier "$cluster"; }; then
        echo "ISSUE [$region]: RDS instance '$db' has no $metric alarm"
        found=1
      fi
    done
  done <<< "$dbs"

  for url in $queues; do
    name="${url##*/}"
    if ! has_alarm AWS/SQS ApproximateAgeOfOldestMessage QueueName "$name"; then
      echo "ISSUE [$region]: SQS queue '$name' has no ApproximateAgeOfOldestMessage alarm"
      found=1
    fi
  done
done

if [[ "$found" -eq 0 ]]; then
  echo "No issues found: EC2, RDS and SQS resources all have health alarms."
fi
