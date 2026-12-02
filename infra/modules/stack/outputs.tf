# What the environment roots pass on to the deploy workflow and the operator documentation.

# Site.

output "site_url" {
  description = "Address of the site."
  value       = "https://${local.site_name}"
}

output "distribution_id" {
  description = "ID of the main site's CloudFront distribution."
  value       = aws_cloudfront_distribution.site["main"].id
}

output "extra_sites" {
  description = "Per extra site: the host name; whether its records are in a delegated zone; the record that validates its certificate and the distribution name that the host name's CNAME points to, which whoever runs its DNS needs for a site without a delegated zone; and the ID of its CloudFront distribution."
  value = {
    for key, site in var.extra_sites : key => {
      host_name = site.host_name
      delegated = local.sites[key].delegated
      validation_record = one([
        for option in aws_acm_certificate.viewer[key].domain_validation_options : {
          name  = option.resource_record_name
          type  = option.resource_record_type
          value = option.resource_record_value
        }
      ])
      distribution_domain_name = aws_cloudfront_distribution.site[key].domain_name
      distribution_id          = aws_cloudfront_distribution.site[key].id
    }
  }
}

# ECS.

output "cluster_name" {
  description = "Name of the ECS cluster."
  value       = aws_ecs_cluster.main.name
}

output "service_name" {
  description = "Name of the application's ECS service."
  value       = aws_ecs_service.app.name
}

output "app_template_family" {
  description = "Task definition family that OpenTofu keeps the application's configuration in."
  value       = aws_ecs_task_definition.app_template.family
}

output "job_template_family" {
  description = "Task definition family that OpenTofu keeps the one-off job's configuration in."
  value       = aws_ecs_task_definition.job_template.family
}

output "app_family" {
  description = "Task definition family that the deploy workflow registers application releases in."
  value       = local.app_family
}

output "job_family" {
  description = "Task definition family that the deploy workflow registers job releases in; migrations, the weekly commands and run-task use it."
  value       = local.job_family
}

# Roles.

output "deploy_role_arn" {
  description = "ARN of the role that the GitHub deploy workflow assumes for this stack."
  value       = aws_iam_role.deploy.arn
}

# Data.

output "log_group_name" {
  description = "CloudWatch log group of the containers' output."
  value       = aws_cloudwatch_log_group.app.name
}

output "db_identifier" {
  description = "Identifier of the RDS instance."
  value       = aws_db_instance.main.identifier
}

output "media_bucket" {
  description = "Name of the bucket that holds the photographs."
  value       = aws_s3_bucket.media.bucket
}

output "export_bucket" {
  description = "Name of the bucket that one-off contest exports are uploaded to."
  value       = aws_s3_bucket.export.bucket
}

# Network, for run-task.

output "public_subnet_ids" {
  description = "Subnets that tasks run in."
  value       = aws_subnet.public[*].id
}

output "service_security_group_id" {
  description = "Security group of the stack's tasks, for one-off tasks too."
  value       = aws_security_group.service.id
}
