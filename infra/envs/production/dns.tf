# The zone was made by hand and is delegated from the rola.si zone at Cloudflare, so a new
# zone would get new name servers that the delegation does not list. It lives in this root,
# not in the module, so that destroying the stack keeps it.
resource "aws_route53_zone" "site" {
  name          = "staging.rola.si"
  comment       = "Rola staging environment; delegated from Cloudflare"
  force_destroy = false

  lifecycle {
    prevent_destroy = true
  }
}

# Only Amazon may issue certificates for the zone's names.
resource "aws_route53_record" "caa" {
  zone_id = aws_route53_zone.site.zone_id
  name    = aws_route53_zone.site.name
  type    = "CAA"
  ttl     = 3600
  records = ["0 issue \"amazon.com\""]
}

# The zones of host names that their owners delegate to this account, for extra sites. They
# live in this root, not in the module, so that destroying the stack keeps each zone and the
# name servers that its owner's delegation lists. Removing a host name deletes its zone;
# "Extra sites" in docs/aws.rst says when that is safe.
resource "aws_route53_zone" "delegated" {
  for_each = var.delegated_zones

  name          = each.key
  comment       = "Rola production extra site; delegated by its owner"
  force_destroy = false
}

# The same as the site zone's. While a host name still points at the server it moves from,
# that server's certificate authority must stay allowed, so the record waits for the cutover.
resource "aws_route53_record" "delegated_caa" {
  for_each = { for host_name, zone in var.delegated_zones : host_name => zone if zone.interim_address == null }

  zone_id = aws_route53_zone.delegated[each.key].zone_id
  name    = each.key
  type    = "CAA"
  ttl     = 3600
  records = ["0 issue \"amazon.com\""]
}

# An import block is inert once its resource is in state.
import {
  to = aws_route53_zone.site
  id = "Z087253038VUZFO2QOA5R"
}

import {
  to = aws_route53_record.caa
  id = "Z087253038VUZFO2QOA5R_staging.rola.si_CAA"
}
