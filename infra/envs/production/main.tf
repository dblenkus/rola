module "stack" {
  source = "../../modules/stack"

  env               = "production"
  aws_account_id    = var.aws_account_id
  github_repository = var.github_repository

  # The site is the zone apex, staging.rola.si, until the launch moves it to app.rola.si.
  zone_id   = aws_route53_zone.site.zone_id
  zone_name = aws_route53_zone.site.name

  extra_sites = var.extra_sites
  delegated_zones = {
    for host_name, zone in var.delegated_zones : host_name => {
      zone_id         = aws_route53_zone.delegated[host_name].zone_id
      interim_address = zone.interim_address
    }
  }

  vpc_cidr = "10.10.0.0/16"

  # A literal, so that no command-line variable can switch production off.
  running       = true
  desired_count = var.desired_count

  db_multi_az         = false
  db_kms_key_arn      = aws_kms_key.database.arn
  db_password_version = 2
  web_concurrency     = 2

  # The photographs have no other backup. The bucket's lifecycle rule keeps earlier versions
  # for 30 days.
  media_versioning = true

  # The rate rule only counts until real traffic shows a safe limit.
  waf_rate_action = "count"

  mail_from_address = "no-reply@rola.si"
  alert_email       = var.alert_email
}
