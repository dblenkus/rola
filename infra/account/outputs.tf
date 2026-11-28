output "repository_urls" {
  description = "Registry URLs of the application images, by image name."
  value       = { for name, repository in aws_ecr_repository.app : name => repository.repository_url }
}

output "github_publish_role_arn" {
  description = "Role that the GitHub workflow assumes to push images."
  value       = aws_iam_role.github_publish.arn
}
