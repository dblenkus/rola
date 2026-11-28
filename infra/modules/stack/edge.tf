# CloudFront in front of the load balancer, on the flat-rate plan, with nothing cached. The
# distribution, the web ACL, the certificates and the plan stay while the stack is off, so
# switching it on or off never redeploys CloudFront.

# CloudFront accepts viewer certificates from us-east-1 only.
resource "aws_acm_certificate" "viewer" {
  region            = "us-east-1"
  domain_name       = local.site_name
  validation_method = "DNS"

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_acm_certificate_validation" "viewer" {
  region          = "us-east-1"
  certificate_arn = aws_acm_certificate.viewer.arn
  validation_record_fqdns = [
    for option in aws_acm_certificate.viewer.domain_validation_options : aws_route53_record.validation[option.domain_name].fqdn
  ]
}

# The load balancer's certificate covers the origin name that CloudFront connects to and the
# site name, which CloudFront checks because it forwards the viewer's Host header.
resource "aws_acm_certificate" "origin" {
  domain_name               = local.origin_name
  subject_alternative_names = [local.site_name]
  validation_method         = "DNS"

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_acm_certificate_validation" "origin" {
  certificate_arn = aws_acm_certificate.origin.arn
  validation_record_fqdns = [
    for option in aws_acm_certificate.origin.domain_validation_options : aws_route53_record.validation[option.domain_name].fqdn
  ]
}

# The flat-rate plan requires a web ACL and allows five rules, rule groups counted as one.
# Its name must never change: the plan blocks replacing the web ACL while it is subscribed.
resource "aws_wafv2_web_acl" "site" {
  region = "us-east-1"
  name   = local.name
  scope  = "CLOUDFRONT"

  default_action {
    allow {}
  }

  rule {
    name     = "ip-reputation"
    priority = 0

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        vendor_name = "AWS"
        name        = "AWSManagedRulesAmazonIpReputationList"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name}-ip-reputation"
      sampled_requests_enabled   = false
    }
  }

  rule {
    name     = "known-bad-inputs"
    priority = 1

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        vendor_name = "AWS"
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name}-known-bad-inputs"
      sampled_requests_enabled   = false
    }
  }

  rule {
    name     = "rate-per-address"
    priority = 2

    action {
      dynamic "count" {
        for_each = var.waf_rate_action == "count" ? [1] : []

        content {}
      }

      dynamic "block" {
        for_each = var.waf_rate_action == "block" ? [1] : []

        content {}
      }
    }

    statement {
      rate_based_statement {
        aggregate_key_type    = "IP"
        limit                 = var.waf_rate_limit
        evaluation_window_sec = 300
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${local.name}-rate-per-address"
      sampled_requests_enabled   = false
    }
  }

  # Sampled requests would keep viewers' addresses and request details for three hours.
  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = local.name
    sampled_requests_enabled   = false
  }
}

locals {
  # Managed policies: the flat-rate plan's lower tiers do not allow custom ones, and only
  # CachingDisabled guarantees that error responses are not cached either.
  cloudfront_caching_disabled_policy_id = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
  cloudfront_all_viewer_policy_id       = "216adef6-5c7f-47e4-b989-5492eafa07d3"
}

resource "aws_cloudfront_distribution" "site" {
  enabled         = true
  comment         = local.name
  aliases         = [local.site_name]
  price_class     = "PriceClass_All"
  http_version    = "http2"
  is_ipv6_enabled = var.ipv6_enabled
  web_acl_id      = aws_wafv2_web_acl.site.arn

  # The origin is a stable name in the stack's zone, not the load balancer's own name, which
  # changes every time the stack is switched on.
  origin {
    origin_id           = "load-balancer"
    domain_name         = local.origin_name
    connection_attempts = 1

    custom_header {
      name  = "X-Origin-Verify"
      value = random_password.origin[var.origin_secret_active].result
    }

    custom_origin_config {
      http_port                = 80
      https_port               = 443
      origin_protocol_policy   = "https-only"
      origin_ssl_protocols     = ["TLSv1.2"]
      origin_read_timeout      = 120
      origin_keepalive_timeout = 5
    }
  }

  # One behaviour for everything: nginx and Django set their own caching headers, and the
  # document must never be cached because it carries a nonce. Compression is left to nginx,
  # which keeps the API responses uncompressed.
  default_cache_behavior {
    target_origin_id         = "load-balancer"
    viewer_protocol_policy   = "redirect-to-https"
    allowed_methods          = ["DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"]
    cached_methods           = ["GET", "HEAD"]
    cache_policy_id          = local.cloudfront_caching_disabled_policy_id
    origin_request_policy_id = local.cloudfront_all_viewer_policy_id
    compress                 = false
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    acm_certificate_arn      = aws_acm_certificate_validation.viewer.certificate_arn
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.2_2021"
  }
}

# The subscription depends on the distribution and the web ACL, so it is created last and
# cancelled first; a Free plan is cancelled at once.
resource "aws_pricingplanmanager_subscription" "site" {
  count = var.plan_tier == null ? 0 : 1

  plan_family = "CloudFront"
  plan_tier   = var.plan_tier
  resource_arns = concat(
    [aws_cloudfront_distribution.site.arn, aws_wafv2_web_acl.site.arn],
    var.plan_attach_zone ? ["arn:aws:route53:::hostedzone/${var.zone_id}"] : [],
  )
}
