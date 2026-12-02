variable "aws_account_id" {
  type        = string
  description = "ID of the AWS account that holds Rola. The provider refuses to run against any other account."

  validation {
    condition     = can(regex("^[0-9]{12}$", var.aws_account_id))
    error_message = "The account ID must be 12 digits."
  }
}

variable "github_repository" {
  type        = string
  description = "GitHub repository, as owner/name, whose deploy workflow may assume this stack's deploy role. The module validates it."
}

variable "alert_email" {
  type        = string
  description = "Address that the stack's alert topics notify."
  sensitive   = true

  validation {
    condition     = can(regex("^[^@[:space:]]+@[^@[:space:]]+\\.[^@[:space:]]+$", var.alert_email))
    error_message = "The alert address must be an email address."
  }
}

# The first apply runs with 0, because no image has been deployed yet; the deploy workflow
# then registers the first release and the next apply starts the task.
variable "desired_count" {
  type        = number
  description = "Number of application tasks. Use 0 only for the first apply, before the first deploy."
  default     = 1

  validation {
    condition     = var.desired_count >= 0 && floor(var.desired_count) == var.desired_count
    error_message = "desired_count must be a whole number of at least 0."
  }
}

variable "extra_sites" {
  type = map(object({
    host_name = string
    plan_tier = optional(string, "FREE")
  }))
  description = "Further host names of the site, outside its zone, each served as an extra site; the module validates them. Set in the untracked local.auto.tfvars, because the repository does not name other owners' host names."
  default     = {}
}

variable "delegated_zones" {
  type = map(object({
    interim_address = optional(string)
  }))
  description = "Host names outside the environment's zone that their owners delegate to this account, each of which gets a hosted zone. While interim_address is set, the host name points at that IPv4 address, the server the site moves from, instead of at the extra site of that host name. Set in the untracked local.auto.tfvars."
  default     = {}
}
