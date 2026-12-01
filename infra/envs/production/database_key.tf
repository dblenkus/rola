# The key of the production database, its snapshots and its backups. A customer managed key,
# because snapshots under the AWS managed key of RDS cannot be shared with or copied to
# another account. It lives in this root, not in the module, so that destroying the stack
# keeps it: a final snapshot or an AWS Backup recovery point is unreadable without its key.
#
# No key policy is given, so KMS applies its default one, which lets the account's IAM
# policies govern the key.
resource "aws_kms_key" "database" {
  description             = "Rola production database, its snapshots and its backups"
  enable_key_rotation     = true
  deletion_window_in_days = 30

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_kms_alias" "database" {
  name          = "alias/rola-production-database"
  target_key_id = aws_kms_key.database.key_id
}
