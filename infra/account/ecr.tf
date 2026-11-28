resource "aws_ecr_repository" "app" {
  for_each = toset(["backend", "frontend"])

  name                 = "rola-${each.key}"
  image_tag_mutability = "IMMUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }

  lifecycle {
    prevent_destroy = true
  }
}

# Only tagged images are counted, so the untagged images that an image index
# refers to (one per platform, and the attestations) are never expired on their
# own while the index is kept.
resource "aws_ecr_lifecycle_policy" "app" {
  for_each = aws_ecr_repository.app

  repository = each.value.name
  policy = jsonencode({
    rules = [
      {
        rulePriority = 1
        description  = "Keep the newest 60 tagged images."
        selection = {
          tagStatus      = "tagged"
          tagPatternList = ["*"]
          countType      = "imageCountMoreThan"
          countNumber    = 60
        }
        action = {
          type = "expire"
        }
      },
    ]
  })
}
