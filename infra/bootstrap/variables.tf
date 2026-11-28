variable "aws_account_id" {
  type        = string
  description = "ID of the AWS account that holds Rola. The provider refuses to run against any other account."

  validation {
    condition     = can(regex("^[0-9]{12}$", var.aws_account_id))
    error_message = "The account ID must be 12 digits."
  }
}
