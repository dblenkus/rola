# OpenTofu owns the two template families, which carry the configuration and a placeholder
# image tag. The deploy pipeline copies them into the app and job families with real image
# tags, so the latest revision of those families is always a release.
#
# Every field that ECS fills in with a default is written out, and the environment lists are
# sorted by name, because ECS returns its defaults and the provider would otherwise plan a
# change on every run.

locals {
  backend_image  = "${local.backend_repository_url}:${var.template_image_tag}"
  frontend_image = "${local.frontend_repository_url}:${var.template_image_tag}"

  # Logs of every container go to the stack's group, one stream prefix per container.
  # Non-blocking mode keeps a slow CloudWatch from stalling the application.
  log_configuration = {
    for container in ["static", "backend", "frontend", "job"] : container => {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.app.name
        awslogs-region        = local.region
        awslogs-stream-prefix = container
        mode                  = "non-blocking"
      }
      secretOptions = []
    }
  }

  app_containers = [
    # Init container: collects the static files into the task volume that nginx serves.
    {
      name                   = "static"
      image                  = local.backend_image
      essential              = false
      cpu                    = 0
      command                = ["python", "manage.py", "collectstatic", "--noinput"]
      environment            = local.backend_environment
      secrets                = local.backend_secrets
      portMappings           = []
      mountPoints            = [{ sourceVolume = "static", containerPath = "/storage/static", readOnly = false }]
      volumesFrom            = []
      systemControls         = []
      readonlyRootFilesystem = false
      logConfiguration       = local.log_configuration.static
    },
    {
      name        = "backend"
      image       = local.backend_image
      essential   = true
      cpu         = 0
      environment = local.backend_environment
      secrets     = local.backend_secrets
      dependsOn   = [{ containerName = "static", condition = "SUCCESS" }]
      # Gunicorn is reached on localhost only; no security group rule admits port 8000.
      portMappings   = []
      mountPoints    = []
      volumesFrom    = []
      systemControls = []
      # A TCP connect, not readinesscheck: a database outage must not make ECS replace the
      # task again and again, and readinesscheck would boot Django every 15 seconds.
      healthCheck = {
        command     = ["CMD", "python", "-c", "import socket; socket.create_connection(('127.0.0.1', 8000), 2).close()"]
        interval    = 15
        timeout     = 5
        retries     = 3
        startPeriod = 30
      }
      # ECS Exec needs an init process to reap the processes it starts.
      linuxParameters = { initProcessEnabled = true }
      # The Fargate maximum, so that Gunicorn can finish a long request after SIGTERM.
      stopTimeout = 120
      # ECS Exec and the uploads, archives and Gunicorn heartbeats in /tmp need a writable
      # root file system.
      readonlyRootFilesystem = false
      logConfiguration       = local.log_configuration.backend
    },
    {
      name      = "frontend"
      image     = local.frontend_image
      essential = true
      cpu       = 0
      # nginx reaches Gunicorn inside the task; an IP literal needs no resolver, and Fargate
      # has no Docker DNS.
      environment    = [{ name = "ROLA_BACKEND_ADDRESS", value = "127.0.0.1:8000" }]
      dependsOn      = [{ containerName = "backend", condition = "HEALTHY" }]
      portMappings   = [{ containerPort = 8080, hostPort = 8080, protocol = "tcp" }]
      mountPoints    = [{ sourceVolume = "static", containerPath = "/storage/static", readOnly = true }]
      volumesFrom    = []
      systemControls = []
      # nginx renders its configuration and writes temporary files at run time.
      readonlyRootFilesystem = false
      logConfiguration       = local.log_configuration.frontend
    },
  ]

  # One-off tasks: migrations before a deploy, the weekly commands and management commands
  # run by hand. The default command is harmless, so that a task started without an override
  # changes nothing.
  job_containers = [
    {
      name                   = "job"
      image                  = local.backend_image
      essential              = true
      cpu                    = 0
      command                = ["python", "manage.py", "check", "--deploy"]
      environment            = local.job_environment
      secrets                = local.backend_secrets
      portMappings           = []
      mountPoints            = []
      volumesFrom            = []
      systemControls         = []
      linuxParameters        = { initProcessEnabled = true }
      readonlyRootFilesystem = false
      logConfiguration       = local.log_configuration.job
    },
  ]
}

resource "aws_ecs_task_definition" "app_template" {
  family                   = local.app_template_family
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = tostring(var.task_cpu)
  memory                   = tostring(var.task_memory)
  execution_role_arn       = aws_iam_role.task_execution.arn
  task_role_arn            = aws_iam_role.task.arn
  container_definitions    = jsonencode(local.app_containers)

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "ARM64"
  }

  # A task-scoped bind mount. The default 20 GiB of ephemeral storage holds it, nginx's
  # temporary files and the archives that the backend builds in /tmp.
  volume {
    name = "static"
  }
}

resource "aws_ecs_task_definition" "job_template" {
  family                   = local.job_template_family
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = tostring(var.job_cpu)
  memory                   = tostring(var.job_memory)
  execution_role_arn       = aws_iam_role.task_execution.arn
  task_role_arn            = aws_iam_role.task.arn
  container_definitions    = jsonencode(local.job_containers)

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "ARM64"
  }
}
