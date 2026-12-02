# Alarms of a running stack, sent by email. A stack that is usually off gets none, because
# the alarms that treat missing data as breaching would fire whenever it is off. The
# thresholds are starting values.
#
# An alarm notifies topics in its own Region only, so the CloudFront alarms, whose metrics
# are in us-east-1, have a topic of their own there.

resource "aws_sns_topic" "alerts" {
  count = var.alarms_enabled ? 1 : 0

  name = "${local.name}-alerts"
}

resource "aws_sns_topic_subscription" "alerts_email" {
  count = var.alarms_enabled ? 1 : 0

  topic_arn = aws_sns_topic.alerts[0].arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_sns_topic" "alerts_us_east_1" {
  count = var.alarms_enabled ? 1 : 0

  region = "us-east-1"
  name   = "${local.name}-alerts"
}

resource "aws_sns_topic_subscription" "alerts_us_east_1_email" {
  count = var.alarms_enabled ? 1 : 0

  region    = "us-east-1"
  topic_arn = aws_sns_topic.alerts_us_east_1[0].arn
  protocol  = "email"
  endpoint  = var.alert_email
}

locals {
  # The alarms_enabled validation requires a running stack, so the load balancer exists.
  load_balancer_dimensions = {
    LoadBalancer = one(aws_lb.main[*].arn_suffix)
    TargetGroup  = aws_lb_target_group.frontend.arn_suffix
  }

  # Each alarm in eu-central-1, by name suffix.
  alarms = {
    target-5xx = {
      description         = "The application answered 5 or more requests with a 5xx status in each of two 5-minute periods."
      namespace           = "AWS/ApplicationELB"
      metric_name         = "HTTPCode_Target_5XX_Count"
      dimensions          = local.load_balancer_dimensions
      statistic           = "Sum"
      period              = 300
      evaluation_periods  = 2
      comparison_operator = "GreaterThanOrEqualToThreshold"
      threshold           = 5
      treat_missing_data  = "notBreaching"
    }
    no-healthy-host = {
      description         = "The load balancer has had no healthy task for 3 minutes."
      namespace           = "AWS/ApplicationELB"
      metric_name         = "HealthyHostCount"
      dimensions          = local.load_balancer_dimensions
      statistic           = "Minimum"
      period              = 60
      evaluation_periods  = 3
      comparison_operator = "LessThanThreshold"
      threshold           = 1
      treat_missing_data  = "breaching"
    }
    # The task count metric is a billed Container Insights metric; the free CPU metric has
    # no data points while no task runs.
    no-running-task = {
      description         = "The service has had no running task for 3 minutes."
      namespace           = "AWS/ECS"
      metric_name         = "CPUUtilization"
      dimensions          = { ClusterName = aws_ecs_cluster.main.name, ServiceName = aws_ecs_service.app.name }
      statistic           = "SampleCount"
      period              = 60
      evaluation_periods  = 3
      comparison_operator = "LessThanThreshold"
      threshold           = 1
      treat_missing_data  = "breaching"
    }
    db-free-storage = {
      description         = "The database has less than 4 GiB of free storage."
      namespace           = "AWS/RDS"
      metric_name         = "FreeStorageSpace"
      dimensions          = { DBInstanceIdentifier = aws_db_instance.main.identifier }
      statistic           = "Minimum"
      period              = 300
      evaluation_periods  = 1
      comparison_operator = "LessThanThreshold"
      threshold           = 4 * 1024 * 1024 * 1024
      treat_missing_data  = "breaching"
    }
    db-freeable-memory = {
      description         = "The database has had less than 100 MiB of freeable memory for 15 minutes."
      namespace           = "AWS/RDS"
      metric_name         = "FreeableMemory"
      dimensions          = { DBInstanceIdentifier = aws_db_instance.main.identifier }
      statistic           = "Average"
      period              = 300
      evaluation_periods  = 3
      comparison_operator = "LessThanThreshold"
      threshold           = 100 * 1024 * 1024
      treat_missing_data  = "breaching"
    }
    # A burstable instance that has used up its CPU credits is billed for surplus credits.
    db-surplus-credits = {
      description         = "The database was billed for surplus CPU credits in the last hour."
      namespace           = "AWS/RDS"
      metric_name         = "CPUSurplusCreditsCharged"
      dimensions          = { DBInstanceIdentifier = aws_db_instance.main.identifier }
      statistic           = "Sum"
      period              = 3600
      evaluation_periods  = 1
      comparison_operator = "GreaterThanThreshold"
      threshold           = 0
      treat_missing_data  = "notBreaching"
    }
  }
}

resource "aws_cloudwatch_metric_alarm" "stack" {
  for_each = { for name, alarm in local.alarms : name => alarm if var.alarms_enabled }

  alarm_name          = "${local.name}-${each.key}"
  alarm_description   = each.value.description
  namespace           = each.value.namespace
  metric_name         = each.value.metric_name
  dimensions          = each.value.dimensions
  statistic           = each.value.statistic
  period              = each.value.period
  evaluation_periods  = each.value.evaluation_periods
  comparison_operator = each.value.comparison_operator
  threshold           = each.value.threshold
  treat_missing_data  = each.value.treat_missing_data
  alarm_actions       = [aws_sns_topic.alerts[0].arn]
  ok_actions          = [aws_sns_topic.alerts[0].arn]
}

# One per distribution.
resource "aws_cloudwatch_metric_alarm" "cloudfront_5xx" {
  for_each = { for key, site in local.sites : key => site if var.alarms_enabled }

  region              = "us-east-1"
  alarm_name          = "${each.value.name}-cloudfront-5xx"
  alarm_description   = "More than 5 % of the site's responses had a 5xx status in each of two 5-minute periods."
  namespace           = "AWS/CloudFront"
  metric_name         = "5xxErrorRate"
  dimensions          = { DistributionId = aws_cloudfront_distribution.site[each.key].id, Region = "Global" }
  statistic           = "Average"
  period              = 300
  evaluation_periods  = 2
  comparison_operator = "GreaterThanThreshold"
  threshold           = 5
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts_us_east_1[0].arn]
  ok_actions          = [aws_sns_topic.alerts_us_east_1[0].arn]
}

# ACM renews a certificate 60 days before it expires, through the extra site's validation
# record. That record is in DNS that someone else runs, or in a delegated zone that resolves
# only while its owner keeps the delegation. A certificate with fewer days left was not
# renewed, most likely because the record no longer resolves.
resource "aws_cloudwatch_metric_alarm" "extra_site_certificate" {
  for_each = { for key, site in var.extra_sites : key => site if var.alarms_enabled }

  region              = "us-east-1"
  alarm_name          = "${local.sites[each.key].name}-certificate-expiry"
  alarm_description   = "The certificate of ${each.value.host_name} expires in less than 45 days and was not renewed."
  namespace           = "AWS/CertificateManager"
  metric_name         = "DaysToExpiry"
  dimensions          = { CertificateArn = aws_acm_certificate.viewer[each.key].arn }
  statistic           = "Minimum"
  period              = 86400
  evaluation_periods  = 1
  comparison_operator = "LessThanThreshold"
  threshold           = 45
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts_us_east_1[0].arn]
  ok_actions          = [aws_sns_topic.alerts_us_east_1[0].arn]
}
