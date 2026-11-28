# The weekly maintenance commands, each a one-off task of the job family that the deploy
# pipeline registers, so they always run the deployed code. Each command has its own
# schedule, so that one failing does not skip the other. Both are disabled while the stack
# is off, when the database is stopped.

locals {
  weekly_commands = {
    clearsessions      = ["python", "manage.py", "clearsessions"]
    deleteorphanphotos = ["python", "manage.py", "deleteorphanphotos"]
  }
}

# The scheduler role trusts only schedules in this group.
resource "aws_scheduler_schedule_group" "main" {
  name = local.name
}

resource "aws_scheduler_schedule" "weekly" {
  for_each = local.weekly_commands

  name                         = "${local.name}-${each.key}"
  group_name                   = aws_scheduler_schedule_group.main.name
  description                  = "Runs manage.py ${each.key} in ${local.name} every Monday."
  schedule_expression          = "cron(0 4 ? * MON *)"
  schedule_expression_timezone = "UTC"
  state                        = var.running ? "ENABLED" : "DISABLED"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_ecs_cluster.main.arn
    role_arn = aws_iam_role.scheduler.arn
    input = jsonencode({
      containerOverrides = [{ name = "job", command = each.value }]
    })

    # The family without a revision runs its latest revision, the latest release. No tags
    # are set, because the scheduler role may not tag tasks.
    ecs_parameters {
      task_definition_arn = "${local.task_definition_arn_prefix}/${local.job_family}"
      launch_type         = "FARGATE"
      platform_version    = "LATEST"
      task_count          = 1

      network_configuration {
        subnets          = aws_subnet.public[*].id
        security_groups  = [aws_security_group.service.id]
        assign_public_ip = true
      }
    }
  }
}
