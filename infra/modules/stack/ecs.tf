resource "aws_ecs_cluster" "main" {
  name = local.cluster_name

  # Container Insights is billed; the alarms use the free AWS/ECS metrics instead.
  setting {
    name  = "containerInsights"
    value = "disabled"
  }

  # ECS Exec sessions are not recorded: their output can hold personal data.
  configuration {
    execute_command_configuration {
      logging = "NONE"
    }
  }
}

resource "aws_ecs_service" "app" {
  name                = local.service_name
  cluster             = aws_ecs_cluster.main.arn
  launch_type         = "FARGATE"
  platform_version    = "LATEST"
  scheduling_strategy = "REPLICA"

  # The deploy pipeline registers the releases and points the service at them, so OpenTofu
  # sets the task definition only when it creates the service.
  task_definition = aws_ecs_task_definition.app_template.arn
  desired_count   = var.running ? var.desired_count : 0

  # Covers the init container, the backend's health check start period and the first
  # load balancer checks.
  health_check_grace_period_seconds = var.running ? 180 : null

  deployment_minimum_healthy_percent = 100
  deployment_maximum_percent         = 200

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  enable_execute_command = true
  propagate_tags         = "SERVICE"
  wait_for_steady_state  = false

  network_configuration {
    subnets          = aws_subnet.public[*].id
    security_groups  = [aws_security_group.service.id]
    assign_public_ip = true
  }

  # A service cannot be attached to a target group that has no load balancer, so the
  # attachment exists only while the stack runs.
  dynamic "load_balancer" {
    for_each = var.running ? [aws_lb_target_group.frontend.arn] : []

    content {
      target_group_arn = load_balancer.value
      container_name   = "frontend"
      container_port   = 8080
    }
  }

  # Tasks start only after the listener forwards to them and the database accepts
  # connections; tasks that fail against a stopped database would trip the circuit breaker.
  depends_on = [aws_lb_listener_rule.origin_verified, terraform_data.db_start]

  lifecycle {
    ignore_changes = [task_definition]
  }
}
