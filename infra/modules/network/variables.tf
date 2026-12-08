variable "name" {
  description = "Name prefix for network resources."
  type        = string
  default     = "oxblood"
}

variable "cidr_block" {
  description = "VPC CIDR."
  type        = string
  default     = "10.40.0.0/16"
}

variable "az_count" {
  description = "Number of AZs (one private subnet each)."
  type        = number
  default     = 2
}

variable "flow_logs_bucket_arn" {
  description = "S3 bucket ARN for VPC flow logs."
  type        = string
}
