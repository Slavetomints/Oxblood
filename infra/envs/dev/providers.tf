provider "aws" {
  region = var.region

  default_tags {
    tags = {
      project     = "oxblood"
      environment = "dev"
      managed_by  = "terraform"
      repo        = "Slavetomints/Oxblood"
    }
  }
}
