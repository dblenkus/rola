# Identity of the stack.

variable "env" {
  type        = string
  description = "Name of the environment, used in every resource name (rola-<env>-...) and SSM path."

  validation {
    condition     = contains(["dev", "production"], var.env)
    error_message = "env must be \"dev\" or \"production\"."
  }
}

variable "aws_account_id" {
  type        = string
  description = "ID of the AWS account, from which the ARNs of account-level resources (registry, OIDC provider, SES identity) are built."

  validation {
    condition     = can(regex("^[0-9]{12}$", var.aws_account_id))
    error_message = "aws_account_id must be 12 digits."
  }
}

variable "aws_cli_profile" {
  type        = string
  description = "AWS CLI profile that the database start and stop script uses."
  default     = "rola"
}

variable "github_repository" {
  type        = string
  description = "GitHub repository (owner/name) whose deploy workflow may assume this stack's deploy role."

  validation {
    condition     = can(regex("^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$", var.github_repository))
    error_message = "github_repository must have the form owner/name."
  }
}

# Names.

variable "zone_id" {
  type        = string
  description = "ID of the Route 53 hosted zone that holds the site and origin records."

  validation {
    condition     = can(regex("^Z[A-Z0-9]+$", var.zone_id))
    error_message = "zone_id must be a Route 53 hosted zone ID."
  }
}

variable "zone_name" {
  type        = string
  description = "Name of the hosted zone that zone_id names, with or without a trailing dot."
}

variable "site_name" {
  type        = string
  description = "Host name of the site. Null means the zone apex."
  default     = null

  validation {
    condition = var.site_name == null ? true : (
      var.site_name == trimsuffix(var.zone_name, ".") ||
      endswith(var.site_name, ".${trimsuffix(var.zone_name, ".")}")
    )
    error_message = "site_name must be the zone name or a name inside the zone, without a trailing dot."
  }
}

variable "extra_sites" {
  type = map(object({
    host_name = string
    plan_tier = optional(string, "FREE")
  }))
  description = "Further host names of the site, outside the zone, each served through its own distribution, certificate, web ACL and plan. The key is a short name used in their resource names; host_name is the host name, plan_tier the tier of its flat-rate plan, FREE when left out. An extra site is always on a plan. An extra site whose host name has a zone in delegated_zones gets its records there; another one's records are in DNS that someone else runs."
  default     = {}

  validation {
    condition = alltrue([
      for key in keys(var.extra_sites) : can(regex("^[a-z][a-z0-9-]{0,15}$", key)) && key != "main"
    ])
    error_message = "Each key of extra_sites must be 1 to 16 lower-case letters, digits or hyphens, start with a letter, and not be \"main\"."
  }

  validation {
    condition = alltrue([
      for site in values(var.extra_sites) :
      can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$", site.host_name))
    ])
    error_message = "Each host_name in extra_sites must be a lower-case DNS name without a trailing dot."
  }

  validation {
    condition = alltrue([
      for site in values(var.extra_sites) : !(
        site.host_name == trimsuffix(var.zone_name, ".") ||
        endswith(site.host_name, ".${trimsuffix(var.zone_name, ".")}")
      )
    ])
    error_message = "Each host_name in extra_sites must be outside the zone; a name inside it is site_name."
  }

  validation {
    condition     = length(distinct([for site in values(var.extra_sites) : site.host_name])) == length(var.extra_sites)
    error_message = "The host names in extra_sites must be distinct."
  }

  validation {
    # An omitted or null plan_tier is "FREE", so every extra site is on a plan.
    condition = alltrue([
      for site in values(var.extra_sites) : contains(["FREE", "PRO", "BUSINESS", "PREMIUM"], site.plan_tier)
    ])
    error_message = "Each plan_tier in extra_sites must be \"FREE\", \"PRO\", \"BUSINESS\" or \"PREMIUM\"."
  }
}

variable "delegated_zones" {
  type = map(object({
    zone_id         = string
    interim_address = optional(string)
  }))
  description = "Hosted zones of host names outside the zone that their owners delegate to this account, keyed by host name. While interim_address is set, the host name points at that IPv4 address, the server the site moves from; without it, at the extra site of that host name."
  default     = {}

  validation {
    condition = alltrue([
      for host_name in keys(var.delegated_zones) :
      can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$", host_name))
    ])
    error_message = "Each key of delegated_zones must be a lower-case DNS name without a trailing dot."
  }

  validation {
    condition = alltrue([
      for host_name in keys(var.delegated_zones) : !(
        host_name == trimsuffix(var.zone_name, ".") ||
        endswith(host_name, ".${trimsuffix(var.zone_name, ".")}")
      )
    ])
    error_message = "Each key of delegated_zones must be outside the zone."
  }

  validation {
    # cidrhost also accepts an IPv6 address, which an A record cannot hold.
    condition = alltrue([
      for zone in values(var.delegated_zones) : zone.interim_address == null ? true : (
        can(cidrhost("${zone.interim_address}/32", 0)) && !strcontains(zone.interim_address, ":")
      )
    ])
    error_message = "Each interim_address in delegated_zones must be null or an IPv4 address."
  }
}

# Network.

variable "vpc_cidr" {
  type        = string
  description = "IPv4 range of the stack's VPC. The subnets are /24 ranges carved out of it."

  validation {
    condition     = can(cidrhost(var.vpc_cidr, 0)) && endswith(var.vpc_cidr, "/16")
    error_message = "vpc_cidr must be an IPv4 /16 range."
  }
}

# Power switch and service.

variable "running" {
  type        = bool
  description = "Whether the stack serves the site. Off removes the load balancer, scales the service to zero and stops the database."
  default     = true
}

variable "desired_count" {
  type        = number
  description = "Number of application tasks while the stack runs."
  default     = 1

  validation {
    condition     = var.desired_count >= 0 && floor(var.desired_count) == var.desired_count
    error_message = "desired_count must be a whole number of at least 0."
  }
}

variable "task_cpu" {
  type        = number
  description = "CPU units of an application task (1024 is one vCPU)."
  default     = 1024

  validation {
    condition     = contains([256, 512, 1024, 2048, 4096], var.task_cpu)
    error_message = "task_cpu must be a Fargate CPU size: 256, 512, 1024, 2048 or 4096."
  }
}

variable "task_memory" {
  type        = number
  description = "Memory of an application task in MiB; it must be a valid Fargate size for task_cpu."
  default     = 2048
}

variable "job_cpu" {
  type        = number
  description = "CPU units of a job task (migrations, weekly commands, one-off commands)."
  default     = 512

  validation {
    condition     = contains([256, 512, 1024, 2048, 4096], var.job_cpu)
    error_message = "job_cpu must be a Fargate CPU size: 256, 512, 1024, 2048 or 4096."
  }
}

variable "job_memory" {
  type        = number
  description = "Memory of a job task in MiB; it must be a valid Fargate size for job_cpu."
  default     = 1024
}

variable "web_concurrency" {
  type        = number
  description = "Number of Gunicorn workers in the backend container."
  default     = 2

  validation {
    condition     = var.web_concurrency >= 1 && floor(var.web_concurrency) == var.web_concurrency
    error_message = "web_concurrency must be a whole number of at least 1."
  }
}

variable "template_image_tag" {
  type        = string
  description = "Image tag in the template task definitions. The deploy pipeline replaces it in the families it registers."
  default     = "unreleased"

  validation {
    condition     = can(regex("^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$", var.template_image_tag))
    error_message = "template_image_tag must be a valid image tag."
  }
}

variable "app_name" {
  type        = string
  description = "Application name that account emails show."
  default     = "Rola"
}

# Database.

variable "db_instance_class" {
  type        = string
  description = "RDS instance class of the database."
  default     = "db.t4g.micro"
}

variable "db_engine_version" {
  type        = string
  description = "PostgreSQL major version. RDS picks the minor version and upgrades it automatically."
  default     = "18"

  validation {
    # The provider suppresses the diff only when the configured version is a prefix of the
    # running one, so a minor version here would plan a downgrade after the first upgrade.
    condition     = can(regex("^[0-9]+$", var.db_engine_version))
    error_message = "db_engine_version must be a major version only, such as \"18\"."
  }
}

variable "db_multi_az" {
  type        = bool
  description = "Whether the database runs with a standby in a second Availability Zone."
  default     = false
}

variable "db_backup_retention_days" {
  type        = number
  description = "Days of automated backups and point-in-time recovery of the database."
  default     = 14

  validation {
    condition     = var.db_backup_retention_days >= 1 && var.db_backup_retention_days <= 35
    error_message = "db_backup_retention_days must be between 1 and 35."
  }
}

variable "db_deletion_protection" {
  type        = bool
  description = "Whether RDS refuses to delete the database."
  default     = true
}

variable "db_skip_final_snapshot" {
  type        = bool
  description = "Whether deleting the database skips the final snapshot and deletes its automated backups."
  default     = false
}

variable "db_kms_key_arn" {
  type        = string
  description = "ARN of the customer managed key that encrypts the database. Null uses the AWS managed key of RDS. Changing it replaces the database: bump db_password_version in the same apply, because a new instance gets a new password."
  default     = null
}

variable "db_apply_immediately" {
  type        = bool
  description = "Whether database changes are applied at once instead of in the maintenance window."
  default     = false
}

# Secret generations. Bumping a version writes a new value; docs/aws.rst describes the rotation.

variable "db_password_version" {
  type        = number
  description = "Generation of the database password. Bump it to write a new password to RDS and SSM."
  default     = 1

  validation {
    condition     = var.db_password_version >= 1 && floor(var.db_password_version) == var.db_password_version
    error_message = "db_password_version must be a whole number of at least 1."
  }
}

variable "django_secret_key_version" {
  type        = number
  description = "Generation of the Django secret key. Bump it to write a new key to SSM."
  default     = 1

  validation {
    condition     = var.django_secret_key_version >= 1 && floor(var.django_secret_key_version) == var.django_secret_key_version
    error_message = "django_secret_key_version must be a whole number of at least 1."
  }
}

# Storage.

variable "media_versioning" {
  type        = bool
  description = "Whether the media bucket keeps previous versions of objects."
  default     = false
}

variable "force_destroy_buckets" {
  type        = bool
  description = "Whether destroying the stack deletes the buckets with their objects."
  default     = false
}

# Load balancer.

variable "alb_deletion_protection" {
  type        = bool
  description = "Whether the load balancer refuses deletion."
  default     = true
}

# Mail.

variable "mail_from_address" {
  type        = string
  description = "Sender address of the application's email. The stack's SMTP user may send only from it."

  validation {
    # The SMTP user is allowed to send through the rola.si identity only, which covers the
    # domain and its subdomains.
    condition     = can(regex("^[A-Za-z0-9._%+-]+@([a-z0-9-]+\\.)*rola\\.si$", var.mail_from_address))
    error_message = "mail_from_address must be an address at rola.si or one of its subdomains."
  }
}

variable "smtp_key_ids" {
  type        = set(string)
  description = "Generations of the SMTP user's access key. IAM allows two keys per user, so two generations overlap during a rotation."
  default     = ["1"]

  validation {
    condition     = length(var.smtp_key_ids) >= 1 && length(var.smtp_key_ids) <= 2
    error_message = "smtp_key_ids must hold one or two generations."
  }
}

variable "smtp_active_key" {
  type        = string
  description = "Generation in smtp_key_ids whose key the application uses."
  default     = "1"

  validation {
    condition     = contains(var.smtp_key_ids, var.smtp_active_key)
    error_message = "smtp_active_key must be one of smtp_key_ids."
  }
}

# Edge.

variable "origin_secret_ids" {
  type        = set(string)
  description = "Generations of the origin header secret. The load balancer accepts every generation, so a rotation adds one before CloudFront switches to it."
  default     = ["1"]

  validation {
    condition     = length(var.origin_secret_ids) >= 1
    error_message = "origin_secret_ids must hold at least one generation."
  }
}

variable "origin_secret_active" {
  type        = string
  description = "Generation in origin_secret_ids that CloudFront sends."
  default     = "1"

  validation {
    condition     = contains(var.origin_secret_ids, var.origin_secret_active)
    error_message = "origin_secret_active must be one of origin_secret_ids."
  }
}

variable "ipv6_enabled" {
  type        = bool
  description = "Whether the distributions accept IPv6 viewers and the site gets an AAAA record."
  default     = true
}

variable "plan_tier" {
  type        = string
  description = "CloudFront flat-rate plan tier of the site's distribution. Null means pay-as-you-go without a plan. An extra site names its own tier in extra_sites."
  default     = "FREE"

  validation {
    condition     = var.plan_tier == null ? true : contains(["FREE", "PRO", "BUSINESS", "PREMIUM"], var.plan_tier)
    error_message = "plan_tier must be null, \"FREE\", \"PRO\", \"BUSINESS\" or \"PREMIUM\"."
  }
}

variable "plan_attach_zone" {
  type        = bool
  description = "Whether the site's flat-rate plan also covers the hosted zone, and each delegated extra site's plan its zone in delegated_zones."
  default     = true
}

variable "waf_rate_limit" {
  type        = number
  description = "Requests per client address in 5 minutes above which a web ACL's rate rule acts. Each site's web ACL counts on its own."
  default     = 2000

  validation {
    condition     = var.waf_rate_limit >= 10 && floor(var.waf_rate_limit) == var.waf_rate_limit
    error_message = "waf_rate_limit must be a whole number of at least 10."
  }
}

variable "waf_rate_action" {
  type        = string
  description = "Action of every web ACL's rate rule: \"count\" only measures, \"block\" refuses."
  default     = "count"

  validation {
    condition     = contains(["count", "block"], var.waf_rate_action)
    error_message = "waf_rate_action must be \"count\" or \"block\"."
  }
}

# Monitoring and backup.

variable "alarms_enabled" {
  type        = bool
  description = "Whether the stack gets its CloudWatch alarms and alert topics."
  default     = true

  validation {
    # Several alarms treat missing data as breaching and would fire while the stack is off.
    condition     = !var.alarms_enabled || var.running
    error_message = "alarms_enabled requires running to be true."
  }
}

variable "alert_email" {
  type        = string
  description = "Address that the alert topics notify. Required when alarms_enabled is true."
  default     = null
  sensitive   = true

  validation {
    condition     = !var.alarms_enabled || var.alert_email != null
    error_message = "alert_email is required when alarms_enabled is true."
  }
}

variable "backup_enabled" {
  type        = bool
  description = "Whether AWS Backup takes weekly backups of the database."
  default     = true
}

variable "log_retention_days" {
  type        = number
  description = "Days that CloudWatch keeps the containers' output."
  default     = 7

  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365], var.log_retention_days)
    error_message = "log_retention_days must be a CloudWatch retention period of at most 365 days."
  }
}
