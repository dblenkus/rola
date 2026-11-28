terraform {
  # Ephemeral resources and write-only arguments need OpenTofu 1.11 or later.
  required_version = ">= 1.11.0"

  required_providers {
    # 6.69.0 adds aws_pricingplanmanager_subscription.
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.69.0, < 7.0.0"
    }
    # 3.7.0 adds the ephemeral random_password.
    random = {
      source  = "hashicorp/random"
      version = ">= 3.7.0, < 4.0.0"
    }
  }
}
