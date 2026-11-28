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

# Holds the state of every root, including this one.
resource "aws_s3_bucket" "state" {
  bucket = "rola-si-opentofu-state"

  lifecycle {
    prevent_destroy = true
  }
}

# Versioning keeps earlier state files, so a broken write can be rolled back.
resource "aws_s3_bucket_versioning" "state" {
  bucket = aws_s3_bucket.state.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "state" {
  bucket = aws_s3_bucket.state.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "state" {
  bucket = aws_s3_bucket.state.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "state" {
  bucket = aws_s3_bucket.state.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

data "aws_iam_policy_document" "state" {
  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = [
      aws_s3_bucket.state.arn,
      "${aws_s3_bucket.state.arn}/*",
    ]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "state" {
  bucket = aws_s3_bucket.state.id
  policy = data.aws_iam_policy_document.state.json

  # Concurrent changes to one bucket's public access settings and policy can fail
  # with a conflicting-operation error, so they run one after the other.
  depends_on = [aws_s3_bucket_public_access_block.state]
}

# Every state write and every lock file leaves a noncurrent version behind;
# 90 days is long enough to notice and roll back a bad write.
resource "aws_s3_bucket_lifecycle_configuration" "state" {
  bucket = aws_s3_bucket.state.id

  rule {
    id     = "expire-noncurrent-versions"
    status = "Enabled"

    filter {}

    noncurrent_version_expiration {
      noncurrent_days = 90
    }
  }

  depends_on = [aws_s3_bucket_versioning.state]
}
