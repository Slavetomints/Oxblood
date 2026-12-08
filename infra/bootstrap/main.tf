data "aws_caller_identity" "current" {}

locals {
  suffix = "${data.aws_caller_identity.current.account_id}-${var.region}"
}

# Terraform state. Locking uses S3 native lockfiles (use_lockfile = true in the
# backend), so no DynamoDB lock table. Versioning lets us recover a clobbered
# state file.
module "state" {
  source                   = "../modules/secure-bucket"
  name                     = "oxblood-tfstate-${local.suffix}"
  versioning               = true
  noncurrent_expire_days   = 90
  noncurrent_keep_versions = 20
}

# Build artifacts (Lambda zips) uploaded by deploy.yml, keyed by git SHA.
# Lives in bootstrap because deploy.yml writes to it before the dev stack
# exists, and it should survive a dev destroy.
module "artifacts" {
  source        = "../modules/secure-bucket"
  name          = "oxblood-artifacts-${local.suffix}"
  expire_days   = 30
  force_destroy = true
}

module "ci_oidc" {
  source               = "../modules/ci-oidc"
  github_repository    = var.github_repository
  github_owner_id      = var.github_owner_id
  github_repository_id = var.github_repository_id
  deploy_environment   = var.deploy_environment
  create_oidc_provider = var.create_oidc_provider
  state_bucket_arn     = module.state.arn
  artifacts_bucket_arn = module.artifacts.arn
}
