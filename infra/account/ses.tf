# The domain was verified by hand; its DKIM and MAIL FROM records live in the
# rola.si zone at Cloudflare, so a new identity would need new records there.
resource "aws_sesv2_email_identity" "domain" {
  email_identity = "rola.si"

  dkim_signing_attributes {
    next_signing_key_length = "RSA_2048_BIT"
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_sesv2_email_identity_mail_from_attributes" "domain" {
  email_identity         = aws_sesv2_email_identity.domain.email_identity
  mail_from_domain       = "mail.rola.si"
  behavior_on_mx_failure = "USE_DEFAULT_VALUE"
}
