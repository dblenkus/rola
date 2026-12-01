# The password is generated anew on every run and never stored in state. RDS and the SSM
# parameter in parameters.tf receive it when db_password_version changes, both from the same
# run, so they hold the same value. A newly created instance receives it too, whatever the
# version: bump db_password_version in any apply that creates the instance again.
ephemeral "random_password" "db" {
  length = 40
  # RDS refuses /, @, " and spaces in a master password.
  special = false
}

resource "aws_db_subnet_group" "main" {
  name        = local.name
  description = "Data subnets of the ${local.name} database"
  subnet_ids  = aws_subnet.data[*].id
}

resource "aws_db_parameter_group" "main" {
  # The family is part of the name, so a major upgrade creates a new group before the old
  # one is removed.
  name        = "${local.name}-postgres${var.db_engine_version}"
  description = "Parameters of the ${local.name} database"
  family      = "postgres${var.db_engine_version}"

  # RDS reports this parameter as applied at reboot whatever is asked for, so the method is
  # written out; otherwise every plan would show a change.
  parameter {
    name         = "rds.force_ssl"
    value        = "1"
    apply_method = "pending-reboot"
  }

  # Error log lines must not carry the failing statement, which can hold personal data.
  parameter {
    name  = "log_error_verbosity"
    value = "terse"
  }

  parameter {
    name  = "log_min_error_statement"
    value = "panic"
  }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_db_instance" "main" {
  identifier = local.name

  engine                      = "postgres"
  engine_version              = var.db_engine_version
  auto_minor_version_upgrade  = true
  allow_major_version_upgrade = false
  engine_lifecycle_support    = "open-source-rds-extended-support-disabled"
  instance_class              = var.db_instance_class
  parameter_group_name        = aws_db_parameter_group.main.name

  storage_type          = "gp3"
  allocated_storage     = 20
  max_allocated_storage = 50
  storage_encrypted     = true
  kms_key_id            = var.db_kms_key_arn

  db_name             = "rola"
  username            = "rola"
  password_wo         = ephemeral.random_password.db.result
  password_wo_version = var.db_password_version

  db_subnet_group_name   = aws_db_subnet_group.main.name
  vpc_security_group_ids = [aws_security_group.db.id]
  publicly_accessible    = false
  multi_az               = var.db_multi_az

  # No log exports: the database's logs stay inside RDS.
  database_insights_mode = "standard"

  # Times are UTC. The backup window comes first so that the maintenance window never
  # overlaps it.
  backup_retention_period = var.db_backup_retention_days
  backup_window           = "01:00-01:30"
  maintenance_window      = "tue:02:00-tue:02:30"
  copy_tags_to_snapshot   = true

  deletion_protection       = var.db_deletion_protection
  skip_final_snapshot       = var.db_skip_final_snapshot
  final_snapshot_identifier = var.db_skip_final_snapshot ? null : "${local.name}-final"
  delete_automated_backups  = var.db_skip_final_snapshot
  apply_immediately         = var.db_apply_immediately
}
