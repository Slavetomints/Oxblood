variable "region" {
  description = "AWS region."
  type        = string
  default     = "us-east-1"
}

variable "sample_retention_days" {
  description = "Days before uploaded samples expire."
  type        = number
  default     = 14
}

variable "artifacts_bucket" {
  description = "Bootstrap artifacts bucket holding Lambda zips. deploy.yml sets this from the ARTIFACTS_BUCKET repo variable."
  type        = string
}

variable "artifact_version" {
  description = "Key prefix of the Lambda zips to deploy (the git SHA). deploy.yml sets this."
  type        = string
}
