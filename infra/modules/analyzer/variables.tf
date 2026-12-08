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

variable "samples_bucket" {
  description = "Samples bucket name and ARN. ObjectCreated events here trigger the analyzer."
  type        = object({ id = string, arn = string })
}

variable "rulesets_bucket" {
  description = "Rulesets bucket name and ARN."
  type        = object({ id = string, arn = string })
}

variable "ruleset_key" {
  description = "Object key of the live ruleset inside the rulesets bucket."
  type        = string
  default     = "ruleset.yar"
}

variable "results_table" {
  description = "Results table name and ARN."
  type        = object({ name = string, arn = string })
}

variable "subnet_ids" {
  description = "Private subnets for the function."
  type        = list(string)
}

variable "security_group_id" {
  description = "Security group for the function (egress to S3/DynamoDB endpoints only)."
  type        = string
}

variable "max_sample_bytes" {
  description = "Objects larger than this are recorded as TOO_LARGE without being downloaded."
  type        = number
  default     = 33554432
}

variable "memory_mb" {
  description = "Function memory. The whole sample is held in memory while scanning."
  type        = number
  default     = 1024
}

variable "timeout_seconds" {
  description = "Function timeout."
  type        = number
  default     = 60
}

variable "log_retention_days" {
  description = "CloudWatch log retention."
  type        = number
  default     = 14
}
