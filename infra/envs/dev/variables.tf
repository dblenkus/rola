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

# Off by default, so a plain "tofu apply" switches dev off and only its state is billed.
variable "running" {
  type        = bool
  description = "Whether dev serves the site. Switch it on with \"tofu apply -var running=true\"."
  default     = false
}

# Switching on with 0 tasks lets the deployment that attaches the load balancer complete while
# no runnable release exists; scaling up afterwards is not a deployment, so the circuit breaker
# cannot roll the service back to its revision without the load balancer.
variable "desired_count" {
  type        = number
  description = "Number of application tasks while dev runs. Use 0 to switch on before a release can run."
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
