variable "project" {
  description = "Name prefix for every resource."
  type        = string
  default     = "adr-lab"

  validation {
    condition     = can(regex("^[a-z0-9-]{3,20}$", var.project))
    error_message = "Use 3-20 lowercase letters, digits or hyphens (it ends up in S3 bucket names)."
  }
}

variable "region" {
  description = "Must be us-east-1: CloudTrail delivers IAM (global) API events to EventBridge only there."
  type        = string
  default     = "us-east-1"

  validation {
    condition     = var.region == "us-east-1"
    error_message = "IAM events only reach EventBridge in us-east-1, so the lab must run there."
  }
}

variable "alert_email" {
  description = "Where detection and remediation alerts are sent. You must confirm the SNS subscription email."
  type        = string

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alert_email))
    error_message = "alert_email must be a valid email address."
  }
}

variable "protected_principal_arns" {
  description = "Principals the remediation code must never modify (your own admin user). Used from slice 2 on."
  type        = list(string)

  validation {
    condition     = length(var.protected_principal_arns) > 0
    error_message = "List at least your own admin user, or the playbooks could quarantine you."
  }
}

variable "dry_run" {
  description = "true = playbooks detect and record but change nothing. Useful for first tests."
  type        = bool
  default     = false
}

variable "trail_log_retention_days" {
  description = "Days to keep CloudTrail log files in S3 before they expire."
  type        = number
  default     = 30
}
