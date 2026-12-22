# Amazon GuardDuty: the "smart" detection path. It spots threats that no single
# CloudTrail event reveals -- e.g. EC2 instance credentials used from outside AWS --
# by correlating behaviour over time. Slower than the fast path (findings take
# minutes), but it sees things a per-API-call rule cannot.
#
# Enabling starts a 30-day free trial. We rely on foundational detection (CloudTrail,
# VPC flow logs, DNS); the pricey Runtime Monitoring agent is NOT auto-enabled, so
# this stays cheap. FIFTEEN_MINUTES is the fastest publishing cadence.

resource "aws_guardduty_detector" "main" {
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
}

output "guardduty_detector_id" {
  value = aws_guardduty_detector.main.id
}
