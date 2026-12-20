#!/usr/bin/env bash
# Runs one Stratus Red Team technique against the lab and prints how fast it was
# detected and fixed. Runs in AWS CloudShell (us-east-1).
#
#   ./attack.sh <stratus-technique-id> [wait_seconds]
#
# Optional: run the attack as the dedicated attacker role instead of your own user:
#   export ATTACKER_ROLE_ARN=arn:aws:iam::<acct>:role/redteam-attacker
#
# Steps: warm up (create the target) -> detonate (the attack, timestamped) ->
#        record the run -> wait -> show detections -> clean up.
set -euo pipefail

TECH="${1:?usage: attack.sh <stratus-technique-id> [wait_seconds]}"
WAIT="${2:-120}"
TABLE="${METRICS_TABLE:-adr-lab-metrics}"
ATTACKER_ROLE_ARN="${ATTACKER_ROLE_ARN:-}"
export AWS_REGION=us-east-1 AWS_DEFAULT_REGION=us-east-1

ts() { date -u +%Y-%m-%dT%H:%M:%S.%3NZ; }

# Stratus runs as the attacker role when ATTACKER_ROLE_ARN is set, otherwise as you.
# AWS CLI calls for recording/querying always use your own CloudShell credentials.
#
# We assume the role through a named profile that chains off CloudShell's container
# credentials. That's the robust way: CloudShell supplies creds via container
# metadata, not env vars, so passing keys by hand doesn't work.
ATTACKER_LABEL="self"
if [ -n "$ATTACKER_ROLE_ARN" ]; then
  mkdir -p ~/.aws
  if ! grep -q "^\[profile adr-attacker\]" ~/.aws/config 2>/dev/null; then
    cat >> ~/.aws/config <<EOF

[profile adr-attacker]
role_arn = $ATTACKER_ROLE_ARN
credential_source = EcsContainer
region = us-east-1
EOF
  fi
  echo "== Attacker identity:"
  aws sts get-caller-identity --profile adr-attacker --query Arn --output text
  ATTACKER_LABEL="$ATTACKER_ROLE_ARN"
fi

stratus_as_attacker() {
  if [ -n "$ATTACKER_ROLE_ARN" ]; then
    # Resolve the profile (assume-role) into concrete temporary keys and give them
    # to Stratus as env vars. Stratus is a Go binary and doesn't read CloudShell's
    # container-credential setup the way the AWS CLI does, so a profile alone fails.
    # Run in a subshell so these creds never leak to the DynamoDB calls below.
    (
      eval "$(aws configure export-credentials --profile adr-attacker --format env)"
      unset AWS_PROFILE AWS_CONTAINER_CREDENTIALS_FULL_URI AWS_CONTAINER_CREDENTIALS_RELATIVE_URI
      stratus "$@"
    )
  else
    stratus "$@"
  fi
}

echo "== 1/5 Warm-up: creating the target for $TECH"
stratus_as_attacker warmup "$TECH"

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-${TECH##*.}"
echo "== 2/5 Detonating (run $RUN_ID, attacker: $ATTACKER_LABEL)"
START=$(ts)
stratus_as_attacker detonate "$TECH"
END=$(ts)

echo "== 3/5 Recording the run"
aws dynamodb put-item --table-name "$TABLE" --item "{
  \"pk\": {\"S\": \"RUN\"}, \"sk\": {\"S\": \"$RUN_ID\"},
  \"technique\": {\"S\": \"$TECH\"}, \"attacker\": {\"S\": \"$ATTACKER_LABEL\"},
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
stratus_as_attacker cleanup "$TECH" || echo "WARN: cleanup reported an error; run 'stratus status' and 'stratus cleanup $TECH --force' if needed."
