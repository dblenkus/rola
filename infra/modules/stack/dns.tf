# Validation records of the main site's viewer certificate and the load balancer's
# certificate; an extra site's record is outside the zone. They are keyed by domain name
# because ACM gives one validation record per domain name in an account, so the site name's
# record serves both certificates.
resource "aws_route53_record" "validation" {
  for_each = merge(
    {
      for option in aws_acm_certificate.viewer["main"].domain_validation_options : option.domain_name => option
    },
    {
      for option in aws_acm_certificate.origin.domain_validation_options : option.domain_name => option
    },
  )

  zone_id         = var.zone_id
  name            = each.value.resource_record_name
  type            = each.value.resource_record_type
  records         = [each.value.resource_record_value]
  ttl             = 60
  allow_overwrite = true
}

resource "aws_route53_record" "site_a" {
  zone_id = var.zone_id
  name    = local.site_name
  type    = "A"

  alias {
    name                   = aws_cloudfront_distribution.site["main"].domain_name
    zone_id                = aws_cloudfront_distribution.site["main"].hosted_zone_id
    evaluate_target_health = false
  }
}

resource "aws_route53_record" "site_aaaa" {
  count = var.ipv6_enabled ? 1 : 0

  zone_id = var.zone_id
  name    = local.site_name
  type    = "AAAA"

  alias {
    name                   = aws_cloudfront_distribution.site["main"].domain_name
    zone_id                = aws_cloudfront_distribution.site["main"].hosted_zone_id
    evaluate_target_health = false
  }
}

# The name CloudFront connects to. It depends on the load balancer, so it is removed before
# the load balancer and never points at an address that someone else could get.
resource "aws_route53_record" "origin" {
  count = var.running ? 1 : 0

  zone_id = var.zone_id
  name    = local.origin_name
  type    = "A"

  alias {
    name                   = aws_lb.main[0].dns_name
    zone_id                = aws_lb.main[0].zone_id
    evaluate_target_health = false
  }
}
