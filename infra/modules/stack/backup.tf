# Weekly backups of the database by AWS Backup, kept for 35 days, in addition to the
# instance's own point-in-time recovery. They outlive the instance, so a deleted database
# can still be restored.

resource "aws_backup_vault" "main" {
  count = var.backup_enabled ? 1 : 0

  name = local.name
}

resource "aws_backup_plan" "main" {
  count = var.backup_enabled ? 1 : 0

  name = "${local.name}-weekly"

  # Sunday 03:00 UTC, clear of the instance's backup window (01:00) and its maintenance
  # window (Tuesday 02:00).
  rule {
    rule_name                    = "weekly"
    target_vault_name            = aws_backup_vault.main[0].name
    schedule                     = "cron(0 3 ? * SUN *)"
    schedule_expression_timezone = "UTC"

    lifecycle {
      delete_after = 35
    }
  }
}

resource "aws_backup_selection" "database" {
  count = var.backup_enabled ? 1 : 0

  name         = "${local.name}-database"
  plan_id      = aws_backup_plan.main[0].id
  iam_role_arn = aws_iam_role.backup[0].arn
  resources    = [aws_db_instance.main.arn]
}
