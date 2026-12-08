terraform {
  required_version = ">= 1.10, < 2.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.73"
    }
  }

  # Starts with local state (the bucket doesn't exist yet). After the first
  # apply, migrate into the bucket it created; see docs/setup.md.
}
