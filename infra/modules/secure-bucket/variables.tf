variable "name" {
  description = "Globally unique bucket name."
  type        = string
}

variable "versioning" {
  description = "Enable object versioning."
  type        = bool
  default     = false
}

variable "force_destroy" {
  description = "Allow terraform destroy to delete a non-empty bucket. Needed for the destroy/redeploy demo."
  type        = bool
  default     = false
}

variable "expire_days" {
  description = "Expire current objects after N days. null disables expiry."
  type        = number
  default     = null
}

variable "noncurrent_expire_days" {
  description = "Expire noncurrent versions after N days (versioned buckets only). null disables."
  type        = number
  default     = null
}

variable "noncurrent_keep_versions" {
  description = "Number of newest noncurrent versions retained regardless of noncurrent_expire_days."
  type        = number
  default     = null
}

variable "extra_policy_json" {
  description = "Additional bucket policy statements (JSON policy document) merged with the TLS-only baseline."
  type        = string
  default     = null
}
