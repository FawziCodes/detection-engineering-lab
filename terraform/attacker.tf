# Optional "attacker" identity, so detonations don't come from your admin user and
# the write-up shows a distinct actor.
#
# Named WITHOUT the project prefix on purpose: the detection pipeline ignores actions
# by "adr-lab-*" roles (loop prevention), so the attacker must not match that prefix
# or its attacks would be invisible.
#
# Blast radius is deliberately tiny: it can only create/modify IAM users named like
# Stratus's own (malicious-iam-user, stratus-red-team-*). It cannot touch your real
# users, so handing it out in a sandbox grants no new power over the account.

data "aws_iam_policy_document" "attacker_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = var.protected_principal_arns # your admin user(s) may assume it
    }
  }
}

resource "aws_iam_role" "attacker" {
  name                 = "redteam-attacker"
  description          = "Red-team identity for Stratus detonations (sandbox only)"
  assume_role_policy   = data.aws_iam_policy_document.attacker_assume.json
  max_session_duration = 3600
}

locals {
  attacker_user_arns = [
    "arn:${local.partition}:iam::${local.account_id}:user/malicious-iam-user",
    "arn:${local.partition}:iam::${local.account_id}:user/stratus-red-team-*",
  ]
}

data "aws_iam_policy_document" "attacker" {
  statement {
    sid = "StratusIamTechniques"
    actions = [
      "iam:CreateUser",
      "iam:DeleteUser",
      "iam:GetUser",
      "iam:TagUser",
      "iam:AttachUserPolicy",
      "iam:DetachUserPolicy",
      "iam:ListAttachedUserPolicies",
      "iam:CreateAccessKey",
      "iam:DeleteAccessKey",
      "iam:ListAccessKeys",
      "iam:CreateLoginProfile",
      "iam:UpdateLoginProfile",
      "iam:DeleteLoginProfile",
      "iam:GetLoginProfile",
    ]
    resources = local.attacker_user_arns
  }

  statement {
    sid       = "WhoAmI"
    actions   = ["sts:GetCallerIdentity"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "attacker" {
  name   = "stratus-iam-techniques"
  role   = aws_iam_role.attacker.id
  policy = data.aws_iam_policy_document.attacker.json
}

output "attacker_role_arn" {
  value = aws_iam_role.attacker.arn
}
