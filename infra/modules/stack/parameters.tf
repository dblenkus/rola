# SecureString parameters that the task definitions inject as secrets. They use the default
# aws/ssm key, so the execution role needs no KMS permission.

resource "aws_ssm_parameter" "db_password" {
  name             = local.parameter_names.db_password
  description      = "Master password of the ${local.name} database"
  type             = "SecureString"
  value_wo         = ephemeral.random_password.db.result
  value_wo_version = var.db_password_version
}

# Like the database password, the key is generated on every run and written only when
# django_secret_key_version changes, so it never reaches the state.
ephemeral "random_password" "django_secret_key" {
  length  = 64
  special = false
}

resource "aws_ssm_parameter" "django_secret_key" {
  name             = local.parameter_names.django_secret_key
  description      = "Django secret key of ${local.name}"
  type             = "SecureString"
  value_wo         = ephemeral.random_password.django_secret_key.result
  value_wo_version = var.django_secret_key_version
}

# The header that proves a request came through CloudFront. It stays in state, because the
# listener rule and the distribution both store it readably.
resource "random_password" "origin" {
  for_each = var.origin_secret_ids

  length = 48
  # A load balancer header condition accepts no special characters.
  special = false
}
