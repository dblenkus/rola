# The role that the GitHub deploy workflow assumes for this stack. It registers the app and
# job families from the templates, runs migrations as a one-off job task and then points the
# service at the new revision.
#
# Whoever can deploy can register a task definition that reads the stack's secrets; that is
# inherent to deploying code. The role can pass only this stack's task roles and register only
# this stack's families. It can still place a task of its own stack in any subnet and security
# group of the account, because ECS has no condition key for them on RunTask; only the other
# stack's secrets, which it cannot read, protect that stack's database. Full separation needs
# one account per environment.
#
# The trust names the GitHub environment alone, and a token for an environment carries no
# branch, so the environment's deployment branch rule is what keeps other branches out.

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
    ]
  }

  # Tags on a new revision or task need TagResource; the condition limits it to tagging at
  # creation, and the resources to this stack's families and tasks.
  statement {
    sid     = "TagOnCreate"
    actions = ["ecs:TagResource"]
    resources = [
      "${local.task_definition_arn_prefix}/${local.app_family}:*",
      "${local.task_definition_arn_prefix}/${local.job_family}:*",
      "arn:aws:ecs:${local.region}:${var.aws_account_id}:task/${local.cluster_name}/*",
    ]

    condition {
      test     = "StringEquals"
      variable = "ecs:CreateAction"
      values   = ["RegisterTaskDefinition", "RunTask"]
    }
  }

  statement {
    sid       = "RunMigrations"
    actions   = ["ecs:RunTask"]
    resources = ["${local.task_definition_arn_prefix}/${local.job_family}:*"]

    condition {
      test     = "ArnEquals"
      variable = "ecs:cluster"
      values   = [local.cluster_arn]
    }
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
