locals {
  name = "rola-${var.env}"

  # The account root creates the registry and the SES identity in Frankfurt, and the stack's
  # ARNs below are built for it; data.tf checks that the provider uses the same Region.
  region = "eu-central-1"

  zone_name   = trimsuffix(var.zone_name, ".")
  site_name   = coalesce(var.site_name, local.zone_name)
  origin_name = "origin.${local.zone_name}"

  # Each site gets its own distribution, viewer certificate, web ACL and plan, named after the
  # stack for the main site and after the stack and the key for an extra site. delegated tells
  # whether an extra site's records are in its zone in delegated_zones. It is decided by the
  # host name, which is known at plan time, unlike a zone's ID before the zone exists.
  sites = {
    for key, site in merge({ main = { host_name = local.site_name, plan_tier = var.plan_tier } }, var.extra_sites) :
    key => merge(site, {
      name      = key == "main" ? local.name : "${local.name}-${key}"
      delegated = key != "main" && contains(keys(var.delegated_zones), site.host_name)
    })
  }

  # The key of the extra site of each host name.
  extra_site_keys = { for key, site in var.extra_sites : site.host_name => key }

  # ECS names. OpenTofu owns the two template families; the deploy pipeline registers the
  # migrate, app and job families from them, so their latest revision is always a real release.
  cluster_name        = local.name
  service_name        = "${local.name}-app"
  app_template_family = "${local.name}-app-template"
  job_template_family = "${local.name}-job-template"
  app_family          = "${local.name}-app"
  job_family          = "${local.name}-job"
  migrate_family      = "${local.name}-migrate"

  cluster_arn                = "arn:aws:ecs:${local.region}:${var.aws_account_id}:cluster/${local.cluster_name}"
  service_arn                = "arn:aws:ecs:${local.region}:${var.aws_account_id}:service/${local.cluster_name}/${local.service_name}"
  task_definition_arn_prefix = "arn:aws:ecs:${local.region}:${var.aws_account_id}:task-definition"

  # Account-level resources that the account root creates. Their names are fixed, so the
  # stack derives them instead of reading the account root's state.
  ecr_registry             = "${var.aws_account_id}.dkr.ecr.${local.region}.amazonaws.com"
  backend_repository_url   = "${local.ecr_registry}/rola-backend"
  frontend_repository_url  = "${local.ecr_registry}/rola-frontend"
  backend_repository_arn   = "arn:aws:ecr:${local.region}:${var.aws_account_id}:repository/rola-backend"
  frontend_repository_arn  = "arn:aws:ecr:${local.region}:${var.aws_account_id}:repository/rola-frontend"
  github_oidc_provider_arn = "arn:aws:iam::${var.aws_account_id}:oidc-provider/token.actions.githubusercontent.com"
  ses_identity_arn         = "arn:aws:ses:${local.region}:${var.aws_account_id}:identity/rola.si"

  log_group_name = "/rola/${var.env}/app"

  parameter_names = {
    db_password       = "/rola/${var.env}/db-password"
    django_secret_key = "/rola/${var.env}/django-secret-key"
    smtp_username     = "/rola/${var.env}/smtp-username"
    smtp_password     = "/rola/${var.env}/smtp-password"
  }

  # Settings of every container that runs the backend image. The lists below are sorted by
  # name, because a for expression over a map iterates in key order, which keeps the
  # container definitions stable between plans. Every value is a non-empty string, because
  # the backend refuses an empty boolean.
  backend_environment_values = {
    ALLOWED_HOSTS                      = join(",", concat([local.site_name], [for site in values(var.extra_sites) : site.host_name]))
    ROLA_APP_NAME                      = var.app_name
    ROLA_AWS_MEDIA_STORAGE_BUCKET_NAME = aws_s3_bucket.media.bucket
    ROLA_AWS_REGION_NAME               = local.region
    ROLA_DEBUG                         = "false"
    ROLA_DEFAULT_FROM_EMAIL            = var.mail_from_address
    ROLA_FRONTEND_URL                  = "https://${local.site_name}"
    # CloudFront, the load balancer and nginx each append to X-Forwarded-For.
    ROLA_NUM_PROXIES        = "3"
    ROLA_POSTGRESQL_HOST    = aws_db_instance.main.address
    ROLA_POSTGRESQL_NAME    = aws_db_instance.main.db_name
    ROLA_POSTGRESQL_PORT    = tostring(aws_db_instance.main.port)
    ROLA_POSTGRESQL_SSLMODE = "true"
    ROLA_POSTGRESQL_USER    = aws_db_instance.main.username
    ROLA_SMTP_HOST          = "email-smtp.${local.region}.amazonaws.com"
    ROLA_SMTP_PORT          = "465"
    ROLA_TRUST_PROXY        = "true"
    # The task role supplies the S3 credentials, and static files stay on the task volume.
    ROLA_USE_S3     = "true"
    ROLA_USE_SES    = "true"
    WEB_CONCURRENCY = tostring(var.web_concurrency)
  }

  backend_environment = [
    for name, value in local.backend_environment_values : { name = name, value = value }
  ]

  # The job container also names the export bucket, which one-off exports upload to.
  job_environment = [
    for name, value in merge(local.backend_environment_values, { EXPORT_BUCKET = aws_s3_bucket.export.bucket }) :
    { name = name, value = value }
  ]

  # ECS resolves these SSM parameters when a task starts.
  backend_secrets = [
    for name, parameter_arn in {
      ROLA_POSTGRESQL_PASSWORD   = aws_ssm_parameter.db_password.arn
      ROLA_SECRET_KEY            = aws_ssm_parameter.django_secret_key.arn
      ROLA_SES_ACCESS_KEY_ID     = aws_ssm_parameter.smtp_username.arn
      ROLA_SES_SECRET_ACCESS_KEY = aws_ssm_parameter.smtp_password.arn
    } : { name = name, valueFrom = parameter_arn }
  ]
}
