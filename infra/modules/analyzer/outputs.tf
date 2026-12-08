output "function_name" {
  description = "Analyzer function name."
  value       = aws_lambda_function.this.function_name
}

output "function_arn" {
  description = "Analyzer function ARN."
  value       = aws_lambda_function.this.arn
}

output "role_arn" {
  description = "Analyzer execution role ARN."
  value       = aws_iam_role.this.arn
}
