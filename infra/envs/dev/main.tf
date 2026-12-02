module "stack" {
  source = "../../modules/stack"

  env               = "dev"
  aws_account_id    = var.aws_account_id
  github_repository = var.github_repository

  # The site is the zone apex, dev.rola.si.
  zone_id   = aws_route53_zone.site.zone_id
  zone_name = aws_route53_zone.site.name

  extra_sites = var.extra_sites
  delegated_zones = {
    for host_name, zone in var.delegated_zones : host_name => {
      zone_id         = aws_route53_zone.delegated[host_name].zone_id
      interim_address = zone.interim_address
    }
  }

  vpc_cidr      = "10.20.0.0/16"
  running       = var.running
  desired_count = var.desired_count

  task_cpu    = 512
  task_memory = 1024
  app_name    = "Rola dev"

  # Dev holds no data worth keeping, so it can be destroyed in one run.
  db_backup_retention_days = 1
  db_deletion_protection   = false
  db_skip_final_snapshot   = true
  db_apply_immediately     = true
  alb_deletion_protection  = false
  force_destroy_buckets    = true

  mail_from_address = "no-reply@dev.rola.si"

  # Dev is usually off, and alarms that treat missing data as breaching would fire then.
  alarms_enabled = false
  backup_enabled = false
}
