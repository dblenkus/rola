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

# A deploy tags the images it rolled out release-<env>-<sha>. The first rule keeps the newest 10
# production releases, and the second the newest 60 tagged images. An image that the first
# rule's tag pattern matches cannot be expired by the second, which still counts it among its
# 60, so the release that production runs does not expire while newer commits are published.
# Dev's release tags match no rule of their own: a dev release is kept like any other image, so
# that deploying it to dev never shortens its life, and an idle dev may find its image gone.
# "Newest" is by the image's push time, not by when it was deployed: a production release older
# than the newest 10 is not protected, even when a rollback made it the running one. Only tagged
# images are counted, so the untagged images that an image index refers to (one per platform,
# and the attestations) are never expired on their own while the index is kept.
resource "aws_ecr_lifecycle_policy" "app" {
  for_each = aws_ecr_repository.app

  repository = each.value.name
  policy = jsonencode({
    rules = [
      {
        rulePriority = 1
        description  = "Keep the newest 10 production releases."
        selection = {
          tagStatus      = "tagged"
          tagPatternList = ["release-production-*"]
          countType      = "imageCountMoreThan"
          countNumber    = 10
        }
        action = {
          type = "expire"
        }
      },
      {
        rulePriority = 2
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
