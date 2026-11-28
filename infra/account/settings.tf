# No bucket in this account is public; a public bucket needs a deliberate change here.
resource "aws_s3_account_public_access_block" "account" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# The setting is per Region; Rola runs only in eu-central-1.
resource "aws_ebs_encryption_by_default" "account" {
  enabled = true
}

# ECS creates this role on first use, which can race the first cluster or
# service that the environment roots create.
resource "aws_iam_service_linked_role" "ecs" {
  aws_service_name = "ecs.amazonaws.com"
}
