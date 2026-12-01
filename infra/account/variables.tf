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
  description = "GitHub repository, as owner/name, whose main branch may push images to the registry."

  validation {
    condition     = can(regex("^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$", var.github_repository))
    error_message = "The repository must be given as owner/name."
  }
}

variable "alert_email" {
  type        = string
  description = "Address of the confirmed email subscription to the rola-alerts topic. It must equal the subscribed address exactly: another value replaces the subscription with an unconfirmed one."
  sensitive   = true

  validation {
    condition     = can(regex("^[^@[:space:]]+@[^@[:space:]]+\\.[^@[:space:]]+$", var.alert_email))
    error_message = "The alert address must be an email address."
  }
}

variable "budget_email" {
  type        = string
  description = "Address that receives the budget notifications and the cost anomaly alerts."
  sensitive   = true

  validation {
    condition     = can(regex("^[^@[:space:]]+@[^@[:space:]]+\\.[^@[:space:]]+$", var.budget_email))
    error_message = "The budget address must be an email address."
  }
}

variable "budget_limit_usd" {
  type        = number
  description = "Monthly limit of the rola-monthly budget in US dollars, tax included. The notifications fire at 80 and 100 percent of it."
  default     = 150

  validation {
    condition     = var.budget_limit_usd > 0
    error_message = "The budget limit must be positive."
  }
}
