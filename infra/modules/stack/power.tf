# The database side of the running switch. The provider's aws_rds_instance_state cannot
# start a stopped instance, so a script started by local-exec starts and stops it. Each
# resource runs its script when it is created: switching on creates db_start, switching off
# creates db_stop, and a replaced instance creates them anew.

resource "terraform_data" "db_start" {
  count = var.running ? 1 : 0

  triggers_replace = aws_db_instance.main.resource_id

  provisioner "local-exec" {
    command = "\"${path.module}/scripts/db-power.sh\" start ${aws_db_instance.main.identifier}"
    environment = {
      AWS_PROFILE = var.aws_cli_profile
      AWS_REGION  = local.region
    }
  }
}

# The service scales to zero before the database stops.
resource "terraform_data" "db_stop" {
  count = var.running ? 0 : 1

  triggers_replace = aws_db_instance.main.resource_id

  provisioner "local-exec" {
    command = "\"${path.module}/scripts/db-power.sh\" stop ${aws_db_instance.main.identifier}"
    environment = {
      AWS_PROFILE = var.aws_cli_profile
      AWS_REGION  = local.region
    }
  }

  depends_on = [aws_ecs_service.app]
}

# AWS starts a stopped instance again after seven days, so a daily schedule stops it again.
# On most days the instance is already stopped and the call fails; with no retries that
# invocation is simply dropped.
resource "aws_scheduler_schedule" "db_stop" {
  count = var.running ? 0 : 1

  name                         = "${local.name}-db-stop"
  group_name                   = aws_scheduler_schedule_group.main.name
  description                  = "Stops the ${local.name} database again while the stack is off."
  schedule_expression          = "cron(0 3 * * ? *)"
  schedule_expression_timezone = "UTC"
  state                        = "ENABLED"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = "arn:aws:scheduler:::aws-sdk:rds:stopDBInstance"
    role_arn = aws_iam_role.scheduler.arn
    input    = jsonencode({ DbInstanceIdentifier = aws_db_instance.main.identifier })

    retry_policy {
      maximum_retry_attempts = 0
    }
  }
}
