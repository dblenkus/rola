# Resources in us-east-1 (the viewer certificate, the web ACL and the CloudFront alarm) set
# the per-resource region argument, so one provider serves both Regions.
provider "aws" {
  region              = "eu-central-1"
  profile             = "rola"
  allowed_account_ids = [var.aws_account_id]

  default_tags {
    tags = {
      Project     = "rola"
      Environment = "production"
      ManagedBy   = "opentofu"
    }
  }
}
