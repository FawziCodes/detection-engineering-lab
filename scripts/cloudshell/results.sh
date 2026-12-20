#!/usr/bin/env bash
# Show every detection recorded so far, newest first. Run any time -- useful for
# picking up GuardDuty detections, which land minutes after the fast path.
#
#   ./results.sh
set -euo pipefail
TABLE="${METRICS_TABLE:-adr-lab-metrics}"
export AWS_REGION=us-east-1 AWS_DEFAULT_REGION=us-east-1

aws dynamodb query --table-name "$TABLE" \
  --key-condition-expression "pk = :p" \
  --expression-attribute-values '{":p":{"S":"DETECTION"}}' \
  --scan-index-forward false \
  --query 'Items[].{playbook:playbook.S,source:source.S,verdict:verdict.S,resource:resource.S,ttd_s:ttd_seconds.N,ttr_s:ttr_seconds.N,at:detected_at.S}' \
  --output table
