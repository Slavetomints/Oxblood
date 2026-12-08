variable "name" {
  description = "Name prefix."
  type        = string
  default     = "oxblood"
}

variable "github_repository" {
  description = "GitHub repository (owner/name) the pipeline watches for candidate PRs."
  type        = string
}

variable "artifacts_bucket" {
  description = "Bucket holding the harness binary uploaded by deploy.yml."
  type        = string
}

variable "artifact_version" {
  description = "Artifact key prefix (the git SHA deploy.yml uploaded under)."
  type        = string
}

variable "samples_bucket" {
  description = "Samples bucket name and ARN. Read by the test stage as the malicious-side corpus."
  type        = object({ id = string, arn = string })
}

variable "corpora_bucket" {
  description = "Corpora bucket name and ARN (goodware/ and testbed/ prefixes)."
  type        = object({ id = string, arn = string })
}

variable "reports_bucket" {
  description = "Reports bucket name and ARN. Receives the JSON test report."
  type        = object({ id = string, arn = string })
}

variable "rulesets_bucket" {
  description = "Rulesets bucket name and ARN. Only the deploy stage writes here."
  type        = object({ id = string, arn = string })
}

variable "ruleset_key" {
  description = "Object key of the live ruleset inside the rulesets bucket."
  type        = string
  default     = "ruleset.yar"
}

variable "results_table" {
  description = "Results table name and ARN. Receives one report item per test run."
  type        = object({ name = string, arn = string })
}

variable "log_retention_days" {
  description = "CloudWatch log retention for the build projects."
  type        = number
  default     = 30
}
