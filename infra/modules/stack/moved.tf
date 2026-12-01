# A state written while a stack had one distribution holds the edge resources and the
# CloudFront alarm without a site key. They are the main site's.

moved {
  from = aws_acm_certificate.viewer
  to   = aws_acm_certificate.viewer["main"]
}

moved {
  from = aws_acm_certificate_validation.viewer
  to   = aws_acm_certificate_validation.viewer["main"]
}

moved {
  from = aws_wafv2_web_acl.site
  to   = aws_wafv2_web_acl.site["main"]
}

moved {
  from = aws_cloudfront_distribution.site
  to   = aws_cloudfront_distribution.site["main"]
}

moved {
  from = aws_pricingplanmanager_subscription.site[0]
  to   = aws_pricingplanmanager_subscription.site["main"]
}

moved {
  from = aws_cloudwatch_metric_alarm.cloudfront_5xx[0]
  to   = aws_cloudwatch_metric_alarm.cloudfront_5xx["main"]
}
