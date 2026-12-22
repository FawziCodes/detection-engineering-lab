# Detection rules + remediation Lambdas.
#
# Each playbook gets its OWN Lambda and its OWN IAM role with only the permissions
# its fix needs (least privilege). Adding a scenario = adding one entry to the map.

locals {
  # Events made by our own remediation roles are excluded at the EventBridge level,
  # so a fix (e.g. PutBucketPolicy) can never re-trigger the rule in a loop.
  self_role_arn_prefix = "arn:${local.partition}:sts::${local.account_id}:assumed-role/${var.project}-"

  playbooks = {
    s3_public = {
      description = "Remove untrusted S3 bucket-policy statements and enforce Block Public Access"
      handler     = "playbooks.s3_public.handler"
      rules = {
        cloudtrail = jsonencode({
          source        = ["aws.s3"]
          "detail-type" = ["AWS API Call via CloudTrail"]
          detail = {
            eventSource  = ["s3.amazonaws.com"]
            eventName    = ["PutBucketPolicy", "PutBucketAcl", "DeleteBucketPublicAccessBlock"]
            errorCode    = [{ exists = false }]
            userIdentity = { arn = [{ "anything-but" = { prefix = local.self_role_arn_prefix } }] }
          }
        })
        guardduty = jsonencode({
          source        = ["aws.guardduty"]
          "detail-type" = ["GuardDuty Finding"]
          detail        = { type = [{ prefix = "Policy:S3/" }] }
        })
      }
      statements = [
        {
          sid = "FixBucketExposure"
          actions = [
            "s3:GetBucketAcl",
            "s3:GetBucketPolicy",
            "s3:PutBucketPolicy",
            "s3:DeleteBucketPolicy",
            "s3:GetBucketPublicAccessBlock",
            "s3:PutBucketPublicAccessBlock",
          ]
          resources = ["arn:${local.partition}:s3:::*"]
        },
      ]
    }

    cloudtrail_tamper = {
      description = "Restart CloudTrail logging after StopLogging and verify it is recording"
      handler     = "playbooks.cloudtrail_tamper.handler"
      rules = {
        cloudtrail = jsonencode({
          source        = ["aws.cloudtrail"]
          "detail-type" = ["AWS API Call via CloudTrail"]
          detail = {
            eventSource  = ["cloudtrail.amazonaws.com"]
            eventName    = ["StopLogging"]
            errorCode    = [{ exists = false }]
            userIdentity = { arn = [{ "anything-but" = { prefix = local.self_role_arn_prefix } }] }
          }
        })
        guardduty = jsonencode({
          source        = ["aws.guardduty"]
          "detail-type" = ["GuardDuty Finding"]
          detail        = { type = ["Stealth:IAMUser/CloudTrailLoggingDisabled"] }
        })
      }
      statements = [
        {
          sid       = "RestartTrails"
          actions   = ["cloudtrail:StartLogging", "cloudtrail:GetTrailStatus"]
          resources = ["arn:${local.partition}:cloudtrail:*:${local.account_id}:trail/*"]
        },
        {
          sid       = "ListTrails"
          actions   = ["cloudtrail:DescribeTrails"]
          resources = ["*"]
        },
      ]
    }

    iam_privesc = {
      description = "Quarantine an IAM user given admin rights or a console password"
      handler     = "playbooks.iam_privesc.handler"
      rules = {
        cloudtrail = jsonencode({
          source        = ["aws.iam"]
          "detail-type" = ["AWS API Call via CloudTrail"]
          detail = {
            eventSource  = ["iam.amazonaws.com"]
            eventName    = ["AttachUserPolicy", "UpdateLoginProfile", "CreateLoginProfile"]
            errorCode    = [{ exists = false }]
            userIdentity = { arn = [{ "anything-but" = { prefix = local.self_role_arn_prefix } }] }
          }
        })
        guardduty = jsonencode({
          source        = ["aws.guardduty"]
          "detail-type" = ["GuardDuty Finding"]
          detail = {
            type = [{ prefix = "PrivilegeEscalation:IAMUser/" }, { prefix = "Persistence:IAMUser/" }]
          }
        })
      }
      statements = [
        {
          sid = "QuarantineUser"
          actions = [
            "iam:PutUserPolicy",
            "iam:ListUserPolicies",
            "iam:ListAttachedUserPolicies",
            "iam:DetachUserPolicy",
            "iam:ListAccessKeys",
            "iam:UpdateAccessKey",
            "iam:DeleteLoginProfile",
          ]
          # The NeverTouchProtected deny (added to every role below) still shields
          # your admin user and the lab's own roles from these actions.
          resources = ["arn:${local.partition}:iam::${local.account_id}:user/*"]
        },
      ]
    }
  }

  # Flatten to one entry per EventBridge rule: "s3_public-cloudtrail" => {...}
  rules = merge([
    for pb, cfg in local.playbooks : {
      for source, pattern in cfg.rules : "${pb}-${source}" => {
        playbook = pb
        pattern  = pattern
      }
    }
  ]...)

  function_names = { for pb, _ in local.playbooks : pb => "${var.project}-${replace(pb, "_", "-")}" }
}

# ---------- Package the shared Lambda code once ----------

data "archive_file" "remediator" {
  type        = "zip"
  source_dir  = "${path.module}/../lambda/remediator"
  output_path = "${path.module}/build/remediator.zip"
}

# ---------- One IAM role per playbook ----------

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "playbook" {
  for_each           = local.playbooks
  name               = local.function_names[each.key]
  description        = each.value.description
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "playbook" {
  for_each = local.playbooks

  dynamic "statement" {
    for_each = each.value.statements
    content {
      sid       = statement.value.sid
      actions   = statement.value.actions
      resources = statement.value.resources
    }
  }

  statement {
    sid       = "WriteMetrics"
    actions   = ["dynamodb:PutItem"]
    resources = [aws_dynamodb_table.metrics.arn]
  }

  statement {
    sid       = "SendAlerts"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }

  statement {
    sid       = "OwnLogsOnly"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.playbook[each.key].arn}:*"]
  }

  # Defence in depth: even a buggy playbook can never touch your admin user
  # or any of the lab's own roles.
  statement {
    sid       = "NeverTouchProtected"
    effect    = "Deny"
    actions   = ["iam:*"]
    resources = concat(var.protected_principal_arns, ["arn:${local.partition}:iam::${local.account_id}:role/${var.project}-*"])
  }
}

resource "aws_iam_role_policy" "playbook" {
  for_each = local.playbooks
  name     = "remediation"
  role     = aws_iam_role.playbook[each.key].id
  policy   = data.aws_iam_policy_document.playbook[each.key].json
}

# ---------- Lambdas ----------

resource "aws_cloudwatch_log_group" "playbook" {
  for_each          = local.playbooks
  name              = "/aws/lambda/${local.function_names[each.key]}"
  retention_in_days = 7
}

resource "aws_lambda_function" "playbook" {
  for_each         = local.playbooks
  function_name    = local.function_names[each.key]
  description      = each.value.description
  role             = aws_iam_role.playbook[each.key].arn
  runtime          = "python3.12"
  architectures    = ["arm64"]
  handler          = each.value.handler
  filename         = data.archive_file.remediator.output_path
  source_code_hash = data.archive_file.remediator.output_base64sha256
  timeout          = 60
  memory_size      = 128

  environment {
    variables = {
      PLAYBOOK             = each.key
      ACCOUNT_ID           = local.account_id
      METRICS_TABLE        = aws_dynamodb_table.metrics.name
      ALERT_TOPIC_ARN      = aws_sns_topic.alerts.arn
      DRY_RUN              = tostring(var.dry_run)
      SELF_ROLE_PREFIX     = "${var.project}-"
      TRUSTED_ACCOUNT_IDS  = local.account_id
      PROTECTED_PRINCIPALS = join(",", var.protected_principal_arns)
    }
  }

  depends_on = [aws_iam_role_policy.playbook, aws_cloudwatch_log_group.playbook]
}

# ---------- EventBridge rules -> Lambda ----------

resource "aws_cloudwatch_event_rule" "playbook" {
  for_each      = local.rules
  name          = "${var.project}-${each.key}"
  description   = "Triggers ${local.function_names[each.value.playbook]}"
  event_pattern = each.value.pattern
}

resource "aws_cloudwatch_event_target" "playbook" {
  for_each = local.rules
  rule     = aws_cloudwatch_event_rule.playbook[each.key].name
  arn      = aws_lambda_function.playbook[each.value.playbook].arn

  retry_policy {
    maximum_retry_attempts       = 4
    maximum_event_age_in_seconds = 3600
  }

  # Events EventBridge can't deliver land here instead of vanishing.
  dead_letter_config {
    arn = aws_sqs_queue.dlq.arn
  }
}

resource "aws_lambda_permission" "playbook" {
  for_each      = local.rules
  statement_id  = "AllowEventBridge-${each.key}"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.playbook[each.value.playbook].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.playbook[each.key].arn
}

# ---------- Dead-letter queue (free tier: 1M requests/month) ----------

resource "aws_sqs_queue" "dlq" {
  name                      = "${var.project}-dlq"
  message_retention_seconds = 1209600 # 14 days
  sqs_managed_sse_enabled   = true
}

data "aws_iam_policy_document" "dlq" {
  statement {
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.dlq.arn]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [for r in aws_cloudwatch_event_rule.playbook : r.arn]
    }
  }
}

resource "aws_sqs_queue_policy" "dlq" {
  queue_url = aws_sqs_queue.dlq.id
  policy    = data.aws_iam_policy_document.dlq.json
}
