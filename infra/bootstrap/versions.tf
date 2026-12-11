terraform {
  required_version = "~> 1.13"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.75.0"
    }
  }

  # The first apply runs with an untracked local backend override, because this
  # root creates the bucket; the state then moves here with "tofu init -migrate-state".
  backend "s3" {
    bucket       = "rola-si-opentofu-state"
    key          = "bootstrap/terraform.tfstate"
    region       = "eu-central-1"
    profile      = "rola"
    encrypt      = true
    use_lockfile = true
  }
}
