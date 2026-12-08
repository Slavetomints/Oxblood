variable "region" {
  description = "AWS region."
  type        = string
  default     = "us-east-1"
}

variable "github_repository" {
  description = "GitHub repository (owner/name) allowed to assume the CI roles."
  type        = string
  default     = "Slavetomints/Oxblood"
}

variable "deploy_environment" {
  description = "GitHub Environment gating terraform apply."
  type        = string
  default     = "dev"
}

variable "create_oidc_provider" {
  description = "Create the GitHub OIDC provider (false if the account already has one)."
  type        = bool
  default     = true
}

variable "budget_email" {
  description = "Email address for AWS Budgets alerts."
  type        = string

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.budget_email))
    error_message = "budget_email must be an email address."
  }
}

variable "budget_monthly_limit_usd" {
  description = "Monthly cost budget (the project target)."
  type        = number
  default     = 10
}

variable "budget_alert_usd" {
  description = "Alert when actual monthly spend crosses this amount."
  type        = number
  default     = 5
}

variable "github_owner_id" {
  description = "Numeric ID of the GitHub account that owns the repository (gh api user --jq .id)."
  type        = number
  default     = 161798204
}

variable "github_repository_id" {
  description = "Numeric ID of the GitHub repository (gh api repos/<owner>/<repo> --jq .id)."
  type        = number
  default     = 1463195609
}
