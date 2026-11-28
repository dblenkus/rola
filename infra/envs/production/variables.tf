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
