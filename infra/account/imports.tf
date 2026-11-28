# These resources were made by hand before this configuration existed. An import
# block is inert once its resource is in state.
#
# The email subscription of the rola-alerts topic has no block: its ARN lets
# anyone unsubscribe the address without credentials, so it stays out of the
# repository. docs/aws.rst shows the import command.

import {
  to = aws_sesv2_email_identity.domain
  id = "rola.si"
}

import {
  to = aws_sesv2_email_identity_mail_from_attributes.domain
  id = "rola.si"
}

import {
  to = aws_sns_topic.alerts
  id = "arn:aws:sns:eu-central-1:${var.aws_account_id}:rola-alerts"
}

import {
  for_each = local.ses_alarms

  to = aws_cloudwatch_metric_alarm.ses[each.key]
  id = each.value.name
}

import {
  to = aws_budgets_budget.monthly
  id = "${var.aws_account_id}:rola-monthly"
}

import {
  to = aws_ce_anomaly_monitor.services
  id = "arn:aws:ce::${var.aws_account_id}:anomalymonitor/a84d25be-be72-4a7e-b926-f5bc29e23401"
}

import {
  to = aws_ce_anomaly_subscription.daily
  id = "arn:aws:ce::${var.aws_account_id}:anomalysubscription/e1607cb3-a3a3-4ff8-b707-2652ae245015"
}
