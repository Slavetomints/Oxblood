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
  description = "Results table stream ARN. MATCHED items are announced."
  type        = string
}

variable "pipeline_name" {
  description = "Rules pipeline whose state changes are announced."
  type        = string
}

variable "github_repository" {
  description = "GitHub repository (owner/name), used to link to candidate PRs."
  type        = string
}

variable "log_retention_days" {
  description = "CloudWatch log retention."
  type        = number
  default     = 14
}
