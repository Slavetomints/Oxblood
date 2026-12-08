output "vpc_id" {
  description = "VPC ID."
  value       = aws_vpc.this.id
}

output "private_subnet_ids" {
  description = "Private subnet IDs for the analyzer Lambda."
  value       = aws_subnet.private[*].id
}

output "analyzer_security_group_id" {
  description = "Security group for the analyzer Lambda."
  value       = aws_security_group.analyzer.id
}

output "s3_endpoint_id" {
  description = "S3 gateway endpoint ID (usable in aws:SourceVpce bucket policy conditions)."
  value       = aws_vpc_endpoint.s3.id
}
