terraform {
  required_version = "~> 1.13"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.73.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "3.9.1"
    }
  }

  backend "s3" {
    bucket       = "rola-si-opentofu-state"
    key          = "envs/production/terraform.tfstate"
    region       = "eu-central-1"
    profile      = "rola"
    encrypt      = true
    use_lockfile = true
  }
}
