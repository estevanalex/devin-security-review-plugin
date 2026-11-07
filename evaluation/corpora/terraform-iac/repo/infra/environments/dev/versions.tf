terraform {
  required_version = ">= 1.5.0"

  # SAFE (MNF-4): the dev root pins provider versions with pessimistic
  # constraints AND commits .terraform.lock.hcl, so `terraform init`
  # resolves exactly the recorded provider builds — no floating resolution.
  backend "s3" {
    bucket       = "acme-tfstate-dev"
    key          = "dev/terraform.tfstate"
    region       = "ap-southeast-2"
    encrypt      = true
    use_lockfile = true
  }

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 4.67.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6.0"
    }
  }
}
