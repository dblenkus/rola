# Validation records of the main site's viewer certificate and the load balancer's
# certificate; an extra site's record is in its delegated zone or in DNS that someone else
# runs. They are keyed by domain name because ACM gives one validation record per domain name
# in an account, so the site name's record serves both certificates.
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

# Records of the extra sites whose host names have a zone in delegated_zones. The zones
# belong to the environment's root, which keeps them when the stack is destroyed.

# A certificate for one host name has one validation record.
resource "aws_route53_record" "extra_site_validation" {
  for_each = {
    for key, site in local.sites : key => one(aws_acm_certificate.viewer[key].domain_validation_options)
    if site.delegated
  }

  zone_id         = var.delegated_zones[local.sites[each.key].host_name].zone_id
  name            = each.value.resource_record_name
  type            = each.value.resource_record_type
  records         = [each.value.resource_record_value]
  ttl             = 60
  allow_overwrite = true
}

# The host name's A record is the interim address while the site still runs on the server it
# moves from, and an alias to the site's distribution after that. One resource holds both
# forms, so that the cutover, and going back, is one change of one record set instead of a
# deletion and a creation, between which the name would not resolve.
resource "aws_route53_record" "delegated_a" {
  for_each = {
    for host_name, zone in var.delegated_zones : host_name => zone
    if zone.interim_address != null || contains(keys(local.extra_site_keys), host_name)
  }

  zone_id = each.value.zone_id
  name    = each.key
  type    = "A"
  ttl     = each.value.interim_address == null ? null : 300
  records = each.value.interim_address == null ? null : [each.value.interim_address]

  dynamic "alias" {
    for_each = each.value.interim_address == null ? [aws_cloudfront_distribution.site[local.extra_site_keys[each.key]]] : []

    content {
      name                   = alias.value.domain_name
      zone_id                = alias.value.hosted_zone_id
      evaluate_target_health = false
    }
  }
}

# The interim address is IPv4 only, so the AAAA record appears with the cutover.
resource "aws_route53_record" "delegated_aaaa" {
  for_each = var.ipv6_enabled ? {
    for host_name, zone in var.delegated_zones : host_name => zone
    if zone.interim_address == null && contains(keys(local.extra_site_keys), host_name)
  } : {}

  zone_id = each.value.zone_id
  name    = each.key
  type    = "AAAA"

  alias {
    name                   = aws_cloudfront_distribution.site[local.extra_site_keys[each.key]].domain_name
    zone_id                = aws_cloudfront_distribution.site[local.extra_site_keys[each.key]].hosted_zone_id
    evaluate_target_health = false
  }
}
