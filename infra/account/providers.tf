provider "aws" {
  region              = "eu-central-1"
  profile             = "rola"
  allowed_account_ids = [var.aws_account_id]

  default_tags {
    tags = {
      Project     = "rola"
      Environment = "account"
      ManagedBy   = "opentofu"
    }
  }
}
