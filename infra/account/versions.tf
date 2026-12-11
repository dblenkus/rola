terraform {
  required_version = "~> 1.13"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.75.0"
    }
  }

  backend "s3" {
    bucket       = "rola-si-opentofu-state"
    key          = "account/terraform.tfstate"
    region       = "eu-central-1"
    profile      = "rola"
    encrypt      = true
    use_lockfile = true
  }
}
