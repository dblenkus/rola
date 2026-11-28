# The zone was made by hand and is delegated from the rola.si zone at Cloudflare, so a new
# zone would get new name servers that the delegation does not list. It lives in this root,
# not in the module, so that destroying the stack keeps it.
resource "aws_route53_zone" "site" {
  name          = "dev.rola.si"
  comment       = "Rola dev environment; delegated from Cloudflare"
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

# An import block is inert once its resource is in state.
import {
  to = aws_route53_zone.site
  id = "Z068219015VVNP7A1NEEW"
}

import {
  to = aws_route53_record.caa
  id = "Z068219015VVNP7A1NEEW_dev.rola.si_CAA"
}
