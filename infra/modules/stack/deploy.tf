# The role that the GitHub deploy workflow assumes for this stack. It registers three families
# from the templates: the migrate family, whose revision it runs as a one-off task to migrate
# the database; the app family, which it points the service at; and, only once that rollout
# has completed, the job family, whose latest revision the schedules and one-off commands run.
#
# Whoever can deploy can register a task definition that reads the stack's secrets; that is
# inherent to deploying code. The role can pass only this stack's task roles and register only
# this stack's families. It can still place a task of its own stack in any subnet and security
# group of the account, because ECS has no condition key for them on RunTask; only the other
# stack's secrets, which it cannot read, protect that stack's database. The stacks also share
# the registry, where ECR has no condition key for an image's tag: either stack's role can give
# a published image any unused tag, the other stack's release tags included. Full separation
# needs one account per environment.

data "aws_iam_policy_document" "deploy_assume" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [local.github_oidc_provider_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.github_repository}:environment:${var.env}"]
    }

    # The subject names only the GitHub environment, whose branch rule is a repository
    # setting that can be changed or deleted; this lets only the deploy workflow as it is on
    # main assume the role.
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:job_workflow_ref"
      values   = ["${var.github_repository}/.github/workflows/deploy.yml@refs/heads/main"]
    }
  }
}

resource "aws_iam_role" "deploy" {
  name               = "${local.name}-deploy"
  description        = "Deploys releases to the ${var.env} stack from the GitHub environment ${var.env}."
  assume_role_policy = data.aws_iam_policy_document.deploy_assume.json
}

resource "aws_iam_role_policy" "deploy" {
  name   = "deploy"
  role   = aws_iam_role.deploy.id
  policy = data.aws_iam_policy_document.deploy.json
}

data "aws_iam_policy_document" "deploy" {
  # DescribeTaskDefinition has no resource-level permissions.
  statement {
    sid       = "ReadTaskDefinitions"
    actions   = ["ecs:DescribeTaskDefinition"]
    resources = ["*"]
  }

  # The new revision's number is not known in advance, so both forms are allowed.
  statement {
    sid     = "RegisterReleases"
    actions = ["ecs:RegisterTaskDefinition"]
    resources = [
      "${local.task_definition_arn_prefix}/${local.app_family}",
      "${local.task_definition_arn_prefix}/${local.app_family}:*",
      "${local.task_definition_arn_prefix}/${local.job_family}",
      "${local.task_definition_arn_prefix}/${local.job_family}:*",
      "${local.task_definition_arn_prefix}/${local.migrate_family}",
      "${local.task_definition_arn_prefix}/${local.migrate_family}:*",
    ]
  }

  statement {
    sid       = "RunMigrations"
    actions   = ["ecs:RunTask"]
    resources = ["${local.task_definition_arn_prefix}/${local.migrate_family}:*"]

    condition {
      test     = "ArnEquals"
      variable = "ecs:cluster"
      values   = [local.cluster_arn]
    }
  }

  # A migration that outlives the workflow, or whose run was cancelled, must not keep running.
  # The service's tasks match too, which the role can already replace through UpdateService.
  statement {
    sid       = "StopMigrations"
    actions   = ["ecs:StopTask"]
    resources = ["arn:aws:ecs:${local.region}:${var.aws_account_id}:task/${local.cluster_name}/*"]
  }

  # The workflow waits for the migration task to stop and reads its exit code.
  statement {
    sid       = "WatchTasks"
    actions   = ["ecs:DescribeTasks"]
    resources = ["arn:aws:ecs:${local.region}:${var.aws_account_id}:task/${local.cluster_name}/*"]
  }

  statement {
    sid       = "UpdateService"
    actions   = ["ecs:DescribeServices", "ecs:UpdateService"]
    resources = [local.service_arn]
  }

  # The workflow refuses an unpublished tag before it changes anything, and after a rollout
  # adds the release-<env>-<sha> tag that the registry's lifecycle policy keeps. Without the
  # layer-upload actions, PutImage can only give an existing image another tag.
  statement {
    sid = "TagReleaseImages"
    actions = [
      "ecr:BatchGetImage",
      "ecr:DescribeImages",
      "ecr:PutImage",
    ]
    resources = [local.backend_repository_arn, local.frontend_repository_arn]
  }

  statement {
    sid       = "PassTaskRoles"
    actions   = ["iam:PassRole"]
    resources = [aws_iam_role.task_execution.arn, aws_iam_role.task.arn]

    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["ecs-tasks.amazonaws.com"]
    }
  }
}
