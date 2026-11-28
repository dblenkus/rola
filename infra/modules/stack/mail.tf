# SES accepts SMTP credentials only, which the task role cannot supply, so each stack has its
# own IAM user that may send only from the stack's address. The key's secret and SMTP
# password stay in state: the provider has no write-only path for an access key.

resource "aws_iam_user" "smtp" {
  name = "${local.name}-smtp"
}

resource "aws_iam_user_policy" "smtp" {
  name   = "send-from-${var.env}"
  user   = aws_iam_user.smtp.name
  policy = data.aws_iam_policy_document.smtp.json
}

data "aws_iam_policy_document" "smtp" {
  statement {
    actions   = ["ses:SendRawEmail"]
    resources = [local.ses_identity_arn]

    condition {
      test     = "StringEquals"
      variable = "ses:FromAddress"
      values   = [var.mail_from_address]
    }
  }
}

# One key per generation; a rotation adds a generation, switches smtp_active_key to it and
# then removes the old one.
resource "aws_iam_access_key" "smtp" {
  for_each = var.smtp_key_ids

  user = aws_iam_user.smtp.name
}

# The user name is a parameter too, so that a restarting task always reads a matching pair.
resource "aws_ssm_parameter" "smtp_username" {
  name        = local.parameter_names.smtp_username
  description = "SES SMTP user name of ${local.name}"
  type        = "SecureString"
  value       = aws_iam_access_key.smtp[var.smtp_active_key].id
}

resource "aws_ssm_parameter" "smtp_password" {
  name        = local.parameter_names.smtp_password
  description = "SES SMTP password of ${local.name}"
  type        = "SecureString"
  value       = aws_iam_access_key.smtp[var.smtp_active_key].ses_smtp_password_v4
}
