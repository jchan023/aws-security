#!/usr/bin/env bash
# Flags EKS clusters whose API endpoint is open to the internet, that don't log
# the control plane, or that don't encrypt Kubernetes secrets with KMS.
# Compliance: SOC 2 "Log management utilized" and production access controls
# (CC6.1, CC7.2) · NIST 800-53 AC-3/SC-7 (endpoint exposure), AU-2/AU-12
# (audit logging), SC-28 (secrets encryption).
# REQUIRED_EKS_LOGS (default "api audit authenticator") are the control plane
# log types that must be enabled.
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib.sh"

REQUIRED_EKS_LOGS="${REQUIRED_EKS_LOGS:-api audit authenticator}"
echo "=== EKS Cluster Audit (SOC 2 CC6.1/CC7.2 · NIST SC-7, AU-12) ==="
found=0

regions="$(aws ec2 describe-regions --query 'Regions[].RegionName' --output text)"

for region in $regions; do
  for cluster in $(aws eks list-clusters --region "$region" --query 'clusters[]' --output text 2>/dev/null); do
    public="$(aws eks describe-cluster --region "$region" --name "$cluster" \
      --query 'cluster.resourcesVpcConfig.endpointPublicAccess' --output text 2>/dev/null)"
    cidrs="$(aws eks describe-cluster --region "$region" --name "$cluster" \
      --query 'cluster.resourcesVpcConfig.publicAccessCidrs' --output text 2>/dev/null)"
    logs="$(aws eks describe-cluster --region "$region" --name "$cluster" \
      --query 'cluster.logging.clusterLogging[?enabled==`true`].types[]' --output text 2>/dev/null)"
    enc="$(aws eks describe-cluster --region "$region" --name "$cluster" \
      --query 'length(cluster.encryptionConfig || `[]`)' --output text 2>/dev/null)"

    if [[ "$public" == "True" ]] && echo "$cidrs" | grep -qw '0.0.0.0/0'; then
      echo "ISSUE [$region]: EKS cluster '$cluster' API endpoint is public and open to 0.0.0.0/0"
      found=1
    fi
    for need in $REQUIRED_EKS_LOGS; do
      if ! echo "$logs" | grep -qw "$need"; then
        echo "ISSUE [$region]: EKS cluster '$cluster' does not log control plane '$need' events"
        found=1
      fi
    done
    if [[ "${enc:-0}" -eq 0 ]]; then
      echo "ISSUE [$region]: EKS cluster '$cluster' does not encrypt Kubernetes secrets with a KMS key"
      found=1
    fi
  done
done

if [[ "$found" -eq 0 ]]; then
  echo "No issues found: no EKS clusters, or all are private, logged and encrypted."
fi
