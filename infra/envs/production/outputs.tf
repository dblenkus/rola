# The module's outputs, for the deploy workflow's settings and for docs/aws.rst's commands.

output "site_url" {
  description = "Address of the site."
  value       = module.stack.site_url
}

output "distribution_id" {
  description = "ID of the main site's CloudFront distribution."
  value       = module.stack.distribution_id
}

output "extra_sites" {
  description = "Per extra site: the host name; whether its records are in a delegated zone; the record that validates its certificate and the distribution name that the host name's CNAME points to, which whoever runs its DNS needs for a site without a delegated zone; and the ID of its CloudFront distribution."
  value       = module.stack.extra_sites
}

output "delegated_zones" {
  description = "Per host name in delegated_zones, the name servers of its hosted zone, which the owner's NS records for the host name must list."
  value       = { for host_name, zone in aws_route53_zone.delegated : host_name => zone.name_servers }
}

output "cluster_name" {
  description = "Name of the ECS cluster."
  value       = module.stack.cluster_name
}

output "service_name" {
  description = "Name of the application's ECS service."
  value       = module.stack.service_name
}

output "app_template_family" {
  description = "Task definition family that OpenTofu keeps the application's configuration in."
  value       = module.stack.app_template_family
}

output "job_template_family" {
  description = "Task definition family that OpenTofu keeps the one-off job's configuration in."
  value       = module.stack.job_template_family
}

output "app_family" {
  description = "Task definition family that the deploy workflow registers application releases in."
  value       = module.stack.app_family
}

output "job_family" {
  description = "Task definition family that the deploy workflow registers job releases in; migrations, the weekly commands and run-task use it."
  value       = module.stack.job_family
}

output "deploy_role_arn" {
  description = "ARN of the role that the GitHub deploy workflow assumes for this stack."
  value       = module.stack.deploy_role_arn
}

output "log_group_name" {
  description = "CloudWatch log group of the containers' output."
  value       = module.stack.log_group_name
}

output "db_identifier" {
  description = "Identifier of the RDS instance."
  value       = module.stack.db_identifier
}

output "media_bucket" {
  description = "Name of the bucket that holds the photographs."
  value       = module.stack.media_bucket
}

output "export_bucket" {
  description = "Name of the bucket that one-off contest exports are uploaded to."
  value       = module.stack.export_bucket
}

output "public_subnet_ids" {
  description = "Subnets that tasks run in."
  value       = module.stack.public_subnet_ids
}

output "service_security_group_id" {
  description = "Security group of the stack's tasks, for one-off tasks too."
  value       = module.stack.service_security_group_id
}
