provider "aws" {
  region = var.region

  default_tags {
    tags = {
      project    = "oxblood"
      stack      = "bootstrap"
      managed_by = "terraform"
      repo       = var.github_repository
    }
  }
}
