variable "name" {
  description = "Name prefix."
  type        = string
  default     = "oxblood"
}

variable "artifacts_bucket" {
  description = "Bucket holding Lambda zips uploaded by deploy.yml."
  type        = string
}

variable "artifact_version" {
  description = "Artifact key prefix (the git SHA deploy.yml uploaded under)."
  type        = string
}

variable "results_stream_arn" {
  description = "Results table stream ARN. UNMATCHED items wake the drafter."
  type        = string
}

variable "github_repository" {
  description = "GitHub repository (owner/name) that receives candidate rule PRs."
  type        = string
}

variable "base_branch" {
  description = "Branch candidate PRs target."
  type        = string
  default     = "main"
}

variable "model_id" {
  description = "Bedrock inference profile ID used to draft rules. Swap to compare models."
  type        = string
  default     = "us.anthropic.claude-sonnet-4-6"

  validation {
    condition     = can(regex("^(us|global)\\.anthropic\\.", var.model_id))
    error_message = "model_id must be a us. or global. Anthropic inference profile ID."
  }
}

variable "log_retention_days" {
  description = "CloudWatch log retention."
  type        = number
  default     = 14
}
