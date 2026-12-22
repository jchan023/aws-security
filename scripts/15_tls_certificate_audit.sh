#!/usr/bin/env bash
# Flags weak or missing encryption in transit: load balancer listeners that
# serve plain HTTP or use TLS policies that allow TLS 1.0/1.1, ACM certificates
# that are expired or at risk of expiring, and CloudFront distributions that
# allow plain HTTP or old TLS versions.
# Compliance: SOC 2 "Data transmission encrypted" (CC6.7) · NIST 800-53 SC-8
# (Transmission Confidentiality and Integrity), SC-13.
# CERT_WARN_DAYS (default 30) is how close to expiry a certificate that will
# NOT auto-renew is flagged. An ALB HTTP listener is fine if it only redirects.
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib.sh"

CERT_WARN_DAYS="${CERT_WARN_DAYS:-30}"
echo "=== TLS and Certificate Audit (SOC 2 CC6.7 · NIST SC-8) ==="
found=0
now_epoch="$(date +%s)"
warn_epoch=$(( now_epoch + CERT_WARN_DAYS * 86400 ))

# Load balancer TLS policies that still allow TLS 1.0/1.1.
weak_policy() {
  case "$1" in
    ELBSecurityPolicy-2016-08|ELBSecurityPolicy-2015-*|ELBSecurityPolicy-TLS-1-0-*|ELBSecurityPolicy-TLS-1-1-*|ELBSecurityPolicy-FS-2018-06|ELBSecurityPolicy-FS-1-1-*) return 0 ;;
    *) return 1 ;;
  esac
}
weak_cloudfront_tls() {
  case "$1" in SSLv3|TLSv1|TLSv1_2016|TLSv1.1_2016) return 0 ;; *) return 1 ;; esac
}

regions="$(aws ec2 describe-regions --query 'Regions[].RegionName' --output text)"

for region in $regions; do
  lbs="$(aws elbv2 describe-load-balancers --region "$region" \
    --query 'LoadBalancers[].[LoadBalancerArn,LoadBalancerName]' --output text 2>/dev/null)"
  while IFS=$'\t' read -r arn name; do
    [[ -z "$arn" ]] && continue
    listeners="$(aws elbv2 describe-listeners --region "$region" --load-balancer-arn "$arn" \
      --query 'Listeners[].[Protocol,Port,SslPolicy,DefaultActions[0].Type]' --output text 2>/dev/null)"
    while IFS=$'\t' read -r proto port policy action; do
      [[ -z "$proto" ]] && continue
      if [[ "$proto" == "HTTP" && "$action" != "redirect" ]]; then
        echo "ISSUE [$region]: load balancer '$name' port $port serves plain HTTP without redirecting to HTTPS"
        found=1
      elif [[ ( "$proto" == "HTTPS" || "$proto" == "TLS" ) && "$policy" != "None" ]] && weak_policy "$policy"; then
        echo "ISSUE [$region]: load balancer '$name' port $port uses TLS policy $policy (allows TLS 1.0/1.1)"
        found=1
      fi
    done <<< "$listeners"
  done <<< "$lbs"

  for clb in $(aws elb describe-load-balancers --region "$region" \
      --query "LoadBalancerDescriptions[?ListenerDescriptions[?Listener.Protocol=='HTTP']].LoadBalancerName" \
      --output text 2>/dev/null); do
    echo "ISSUE [$region]: classic load balancer '$clb' has a plain HTTP listener"
    found=1
  done

  for arn in $(aws acm list-certificates --region "$region" --certificate-statuses ISSUED EXPIRED \
      --query 'CertificateSummaryList[].CertificateArn' --output text 2>/dev/null); do
    row="$(aws acm describe-certificate --region "$region" --certificate-arn "$arn" \
      --query 'Certificate.[DomainName,Status,NotAfter,Type,RenewalEligibility,RenewalSummary.RenewalStatus,length(InUseBy)]' \
      --output text 2>/dev/null)"
    IFS=$'\t' read -r domain status not_after ctype eligible renewal in_use <<< "$row"
    [[ -z "$domain" ]] && continue
    if [[ "$status" == "EXPIRED" && "${in_use:-0}" -gt 0 ]]; then
      echo "ISSUE [$region]: ACM certificate for '$domain' is EXPIRED and still in use by ${in_use} resource(s)"
      found=1
    elif [[ "$status" == "ISSUED" ]]; then
      exp_epoch="$(to_epoch "$not_after")"
      if [[ "$exp_epoch" -gt 0 && "$exp_epoch" -lt "$warn_epoch" ]] \
         && { [[ "$ctype" == "IMPORTED" ]] || [[ "$eligible" != "ELIGIBLE" ]] || [[ "$renewal" == "FAILED" ]]; }; then
        days=$(( (exp_epoch - now_epoch) / 86400 ))
        echo "ISSUE [$region]: ACM certificate for '$domain' ($ctype) expires in ${days} days and will not auto-renew"
        found=1
      fi
    fi
  done
done

# CloudFront is global (queried through us-east-1).
cf="$(aws cloudfront list-distributions --region us-east-1 \
  --query 'DistributionList.Items[].[Id,ViewerCertificate.MinimumProtocolVersion,DefaultCacheBehavior.ViewerProtocolPolicy]' \
  --output text 2>/dev/null)"
while IFS=$'\t' read -r id minver policy; do
  [[ -z "$id" || "$id" == "None" ]] && continue
  if [[ "$policy" == "allow-all" ]]; then
    echo "ISSUE: CloudFront distribution '$id' allows plain HTTP viewers (ViewerProtocolPolicy allow-all)"
    found=1
  fi
  if weak_cloudfront_tls "$minver"; then
    echo "ISSUE: CloudFront distribution '$id' minimum TLS version is $minver"
    found=1
  fi
done <<< "$cf"

if [[ "$found" -eq 0 ]]; then
  echo "No issues found: listeners, certificates and CloudFront settings use modern TLS."
fi
