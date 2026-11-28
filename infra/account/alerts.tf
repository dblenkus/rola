resource "aws_sns_topic" "alerts" {
  name = "rola-alerts"
}

resource "aws_sns_topic_subscription" "alerts_email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email

  # A changed endpoint replaces the subscription. The new one waits for a
  # confirmation by mail, and the confirmed one would be lost, so a replacement
  # must fail instead.
  lifecycle {
    prevent_destroy = true
  }
}

locals {
  ses_alarms = {
    bounce = {
      name        = "rola-ses-bounce-rate"
      metric_name = "Reputation.BounceRate"
      threshold   = 0.04
      description = "SES bounce rate at or above 4%. AWS reviews the account at 5% and may pause sending at 10%."
    }
    complaint = {
      name        = "rola-ses-complaint-rate"
      metric_name = "Reputation.ComplaintRate"
      threshold   = 0.0008
      description = "SES complaint rate at or above 0.08%. AWS reviews the account at 0.1% and may pause sending at 0.5%."
    }
  }
}

resource "aws_cloudwatch_metric_alarm" "ses" {
  for_each = local.ses_alarms

  alarm_name          = each.value.name
  alarm_description   = each.value.description
  namespace           = "AWS/SES"
  metric_name         = each.value.metric_name
  statistic           = "Maximum"
  period              = 3600
  evaluation_periods  = 1
  threshold           = each.value.threshold
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  ok_actions          = [aws_sns_topic.alerts.arn]
}
