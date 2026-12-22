# The "stopwatch": every detection and remediation writes a timestamped record here.
# Provisioned 5/5 capacity stays inside DynamoDB's always-free allowance (25 RCU/WCU).
#
# Item layout (used from slice 2 on):
#   pk = "RUN"        sk = <run id>                 -> one attack run (technique, start time)
#   pk = "DETECTION"  sk = <detected_at>#<source>#… -> one detection + what was fixed and when

resource "aws_dynamodb_table" "metrics" {
  name           = "${var.project}-metrics"
  billing_mode   = "PROVISIONED"
  read_capacity  = 5
  write_capacity = 5
  hash_key       = "pk"
  range_key      = "sk"

  attribute {
    name = "pk"
    type = "S"
  }

  attribute {
    name = "sk"
    type = "S"
  }

  deletion_protection_enabled = false # it's a lab: destroy must work
}
