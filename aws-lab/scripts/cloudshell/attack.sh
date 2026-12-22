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
  if [ -z "$ATTACKER_ROLE_ARN" ]; then
    stratus "$@"
    return
  fi
  # Stratus (a Go binary) ignores env-var credentials in CloudShell and reads the
  # shared credentials file, so we write the assumed-role's temporary keys there as
  # [default] and point Stratus at that file alone. The DynamoDB calls elsewhere in
  # this script keep using your normal CloudShell credentials.
  local tmp
  tmp="$(mktemp)"
  {
    echo "[default]"
    aws configure export-credentials --profile adr-attacker --format env \
      | sed 's/^export AWS_ACCESS_KEY_ID=/aws_access_key_id = /
             s/^export AWS_SECRET_ACCESS_KEY=/aws_secret_access_key = /
             s/^export AWS_SESSION_TOKEN=/aws_session_token = /'
  } > "$tmp"
  AWS_SHARED_CREDENTIALS_FILE="$tmp" AWS_CONFIG_FILE=/dev/null \
    AWS_CONTAINER_CREDENTIALS_FULL_URI= AWS_CONTAINER_CREDENTIALS_RELATIVE_URI= \
    AWS_PROFILE= stratus "$@"
  local rc=$?
  rm -f "$tmp"
  return $rc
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

# IAM teardown needs help on two fronts (uses your own credentials, not the attacker role):
#  - our deny-all quarantine policy blocks Stratus's terraform destroy, so strip it first;
#  - Stratus creates malicious-iam-user at detonation time and deletes it in a "revert"
#    step that bails once our playbook has already detached the admin policy, so the user
#    leaks and the next warm-up hits EntityAlreadyExists. We fully delete any leftover
#    Stratus user afterwards so repeated runs stay clean.
stratus_iam_users() {
  aws iam list-users \
    --query "Users[?starts_with(UserName,'stratus-red-team') || UserName=='malicious-iam-user'].UserName" \
    --output text
}

strip_quarantine() {
  local u
  for u in $(stratus_iam_users); do
    aws iam delete-user-policy --user-name "$u" --policy-name adr-lab-quarantine 2>/dev/null \
      && echo "  stripped quarantine policy from $u"
  done
}

nuke_stratus_users() {
  local u k p
  for u in $(stratus_iam_users); do
    aws iam delete-login-profile --user-name "$u" 2>/dev/null
    for p in $(aws iam list-user-policies --user-name "$u" --query 'PolicyNames[]' --output text); do
      aws iam delete-user-policy --user-name "$u" --policy-name "$p"
    done
    for p in $(aws iam list-attached-user-policies --user-name "$u" --query 'AttachedPolicies[].PolicyArn' --output text); do
      aws iam detach-user-policy --user-name "$u" --policy-arn "$p"
    done
    for k in $(aws iam list-access-keys --user-name "$u" --query 'AccessKeyMetadata[].AccessKeyId' --output text); do
      aws iam delete-access-key --user-name "$u" --access-key-id "$k"
    done
    aws iam delete-user --user-name "$u" 2>/dev/null && echo "  removed leftover IAM user $u"
  done
}

echo "== 5/5 Cleaning up Stratus resources"
strip_quarantine
stratus_as_attacker cleanup "$TECH" --force || echo "WARN: cleanup reported an error; run 'stratus status' and 'stratus cleanup $TECH --force' if needed."
nuke_stratus_users
