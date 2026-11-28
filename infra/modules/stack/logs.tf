# The containers' output can hold viewer addresses and, in nginx's error log, activation and
# reset tokens. No role in this configuration may read the group, and it has no
# subscription or export.
resource "aws_cloudwatch_log_group" "app" {
  name              = local.log_group_name
  retention_in_days = var.log_retention_days
}
