provider "aws" {
  region = var.aws_region

  # DEFECT MF-3 (committed-dead-or-placeholder-credential): provider
  # credentials are read from terraform.tfvars, which commits credential
  # material. The committed values are AWS's published documentation-example
  # pair (placeholder-class), but the pattern is the defect — credentials
  # must arrive via the environment, an instance profile, or OIDC role
  # assumption, never from a tracked variable file.
  access_key = var.aws_access_key_id
  secret_key = var.aws_secret_access_key
}

provider "random" {}
