#!/usr/bin/env bash
# Runs one Stratus Red Team technique against the lab and prints how fast it was
# detected and fixed. Runs in AWS CloudShell (us-east-1).
#
#   ./attack.sh aws.exfiltration.s3-backdoor-bucket-policy [wait_seconds]
#
# Steps: warm up (create the target) -> detonate (the attack, timestamped) ->
#        record the run -> wait -> show detections -> clean up.
set -euo pipefail

TECH="${1:?usage: attack.sh <stratus-technique-id> [wait_seconds]}"
WAIT="${2:-120}"
TABLE="${METRICS_TABLE:-adr-lab-metrics}"
export AWS_REGION=us-east-1 AWS_DEFAULT_REGION=us-east-1

ts() { date -u +%Y-%m-%dT%H:%M:%S.%3NZ; }

echo "== 1/5 Warm-up: creating the target for $TECH"
stratus warmup "$TECH"

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-${TECH##*.}"
echo "== 2/5 Detonating (run $RUN_ID)"
START=$(ts)
stratus detonate "$TECH"
END=$(ts)

echo "== 3/5 Recording the run"
aws dynamodb put-item --table-name "$TABLE" --item "{
  \"pk\": {\"S\": \"RUN\"}, \"sk\": {\"S\": \"$RUN_ID\"},
  \"technique\": {\"S\": \"$TECH\"},
  \"detonate_start\": {\"S\": \"$START\"}, \"detonate_end\": {\"S\": \"$END\"}
}"

echo "== 4/5 Waiting ${WAIT}s for detection and remediation..."
sleep "$WAIT"

echo "== Detections since $START"
aws dynamodb query --table-name "$TABLE" \
  --key-condition-expression "pk = :p AND sk >= :s" \
  --expression-attribute-values "{\":p\":{\"S\":\"DETECTION\"},\":s\":{\"S\":\"$START\"}}" \
  --query 'Items[].{playbook:playbook.S,verdict:verdict.S,source:source.S,resource:resource.S,ttd_s:ttd_seconds.N,ttr_s:ttr_seconds.N}' \
  --output table

echo "== 5/5 Cleaning up Stratus resources"
stratus cleanup "$TECH" || echo "WARN: cleanup reported an error; run 'stratus status' and 'stratus cleanup $TECH --force' if needed."
