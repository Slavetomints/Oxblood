variable "name" {
  description = "Name prefix."
  type        = string
  default     = "oxblood"
}

variable "sample_retention_days" {
  description = "Days before uploaded samples are expired from the samples bucket."
  type        = number
  default     = 14
}

variable "report_retention_days" {
  description = "Days before rule test reports are expired."
  type        = number
  default     = 180
}

variable "log_retention_days" {
  description = "Days before VPC flow logs are expired."
  type        = number
  default     = 30
}

variable "ruleset_noncurrent_keep_versions" {
  description = "How many previous compiled rulesets to keep for rollback."
  type        = number
  default     = 10
}

variable "force_destroy" {
  description = "Allow destroying non-empty buckets (destroy/redeploy demo)."
  type        = bool
  default     = true
}

variable "table_deletion_protection" {
  description = "DynamoDB deletion protection. Off by default so the destroy/redeploy demo works."
  type        = bool
  default     = false
}
