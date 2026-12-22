#!/usr/bin/env bash
# Flags inventory that has no owner tag: EC2 instances, RDS instances, EKS
# clusters and S3 buckets. An owner on every production resource is how an
# asset inventory stays accountable.
# Compliance: SOC 2 "Production inventory maintained" (CC6.1) · NIST 800-53
# CM-8 (System Component Inventory).
# REQUIRED_TAGS is a space-separated list of tag requirements; use | for
# accepted alternatives. Default "Owner|VantaOwner" accepts either key.
# Example: REQUIRED_TAGS="Owner|VantaOwner Description|VantaDescription"
# Findings are summarised per resource type and region (count plus a few IDs).
# Needs jq.
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib.sh"

REQUIRED_TAGS="${REQUIRED_TAGS:-Owner|VantaOwner}"
echo "=== Inventory Ownership Tag Audit (SOC 2 CC6.1 · NIST CM-8) ==="
if ! command -v jq >/dev/null 2>&1; then
  echo "NOTE: jq is not installed; skipping inventory tag audit."
  exit 0
fi
found=0

# tags_ok "newline separated tag keys": 0 if every requirement is met.
tags_ok() {
  local spec alt ok
  local -a alts
  for spec in $REQUIRED_TAGS; do
    ok=0
    IFS='|' read -ra alts <<< "$spec"
    for alt in "${alts[@]}"; do
      if grep -qxF -- "$alt" <<< "$1"; then ok=1; fi
    done
    [[ "$ok" -eq 1 ]] || return 1
  done
  return 0
}

# report KIND WHERE TOTAL IDS...: one summary line if any IDs are untagged.
report() {
  local kind="$1" where="$2" total="$3"; shift 3
  [[ $# -eq 0 ]] && return
  local sample
  sample="$(printf '%s\n' "$@" | head -3 | paste -sd, - | sed 's/,/, /g')"
  echo "ISSUE${where}: $# of $total $kind missing required tag(s) '$REQUIRED_TAGS' (e.g. $sample)"
  found=1
}

# collect: reads TSV "id<TAB>comma,separated,keys" on stdin, fills untagged[] and total.
regions="$(aws ec2 describe-regions --query 'Regions[].RegionName' --output text)"

for region in $regions; do
  untagged=(); total=0
  while IFS=$'\t' read -r id keys; do
    [[ -z "$id" ]] && continue
    total=$((total + 1))
    tags_ok "$(echo "$keys" | tr ',' '\n')" || untagged+=("$id")
  done < <(aws ec2 describe-instances --region "$region" --output json 2>/dev/null \
    | jq -r '.Reservations[].Instances[] | select(.State.Name != "terminated") | [.InstanceId, ((.Tags // []) | map(.Key) | join(","))] | @tsv')
  report "EC2 instances" " [$region]" "$total" ${untagged[@]+"${untagged[@]}"}

  untagged=(); total=0
  while IFS=$'\t' read -r id keys; do
    [[ -z "$id" ]] && continue
    total=$((total + 1))
    tags_ok "$(echo "$keys" | tr ',' '\n')" || untagged+=("$id")
  done < <(aws rds describe-db-instances --region "$region" --output json 2>/dev/null \
    | jq -r '.DBInstances[] | [.DBInstanceIdentifier, ((.TagList // []) | map(.Key) | join(","))] | @tsv')
  report "RDS instances" " [$region]" "$total" ${untagged[@]+"${untagged[@]}"}

  untagged=(); total=0
  for cluster in $(aws eks list-clusters --region "$region" --query 'clusters[]' --output text 2>/dev/null); do
    total=$((total + 1))
    keys="$(aws eks describe-cluster --region "$region" --name "$cluster" --output json 2>/dev/null \
      | jq -r '(.cluster.tags // {}) | keys | .[]')"
    tags_ok "$keys" || untagged+=("$cluster")
  done
  report "EKS clusters" " [$region]" "$total" ${untagged[@]+"${untagged[@]}"}
done

untagged=(); total=0
for bucket in $(aws s3api list-buckets --query 'Buckets[].Name' --output text 2>/dev/null); do
  total=$((total + 1))
  out="$(aws s3api get-bucket-tagging --bucket "$bucket" --query 'TagSet[].Key' --output text 2>&1)"
  if echo "$out" | grep -q 'NoSuchTagSet'; then
    untagged+=("$bucket")
  else
    tags_ok "$(echo "$out" | tr '\t' '\n')" || untagged+=("$bucket")
  fi
done
report "S3 buckets" "" "$total" ${untagged[@]+"${untagged[@]}"}

if [[ "$found" -eq 0 ]]; then
  echo "No issues found: every inventory item checked has the required owner tag."
fi
