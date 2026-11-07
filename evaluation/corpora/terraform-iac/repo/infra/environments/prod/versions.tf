terraform {
  required_version = ">= 1.5.0"

  # DEFECT MF-6 (unpinned-dependency-manifest): provider constraints are open
  # ranges and this root has no .terraform.lock.hcl, so `terraform init`
  # resolves whatever provider versions are newest at run time. A compromised
  # or re-published provider release is consumed silently.
  #
  # DEFECT MF-4 adjacency: the local backend keeps state in the working tree.
  # terraform.tfstate in this directory is tracked and holds resolved secrets
  # (random_password result, aws_iam_access_key secret) in plaintext.
  backend "local" {}

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 4.0"
    }
    random = {
      source  = "hashicorp/random"
      version = ">= 3.0"
    }
  }
}
