variable "github_repository" {
  description = "GitHub repository in owner/name form."
  type        = string
}

variable "deploy_environment" {
  description = "GitHub Environment the apply job runs in. Its deployment branch policy must be restricted to main."
  type        = string
  default     = "dev"
}

variable "create_oidc_provider" {
  description = "Create the GitHub Actions OIDC provider. Set false if the account already has one (only one per URL is allowed)."
  type        = bool
  default     = true
}

variable "state_bucket_arn" {
  description = "ARN of the Terraform state bucket."
  type        = string
}

variable "artifacts_bucket_arn" {
  description = "ARN of the build artifacts bucket."
  type        = string
}

variable "github_owner_id" {
  description = "Numeric ID of the GitHub account that owns the repository (gh api user --jq .id). Part of the immutable OIDC subject."
  type        = number
}

variable "github_repository_id" {
  description = "Numeric ID of the GitHub repository (gh api repos/<owner>/<repo> --jq .id). Part of the immutable OIDC subject."
  type        = number
}
