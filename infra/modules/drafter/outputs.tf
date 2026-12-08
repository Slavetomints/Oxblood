output "function_name" {
  description = "Drafter function name."
  value       = aws_lambda_function.this.function_name
}

output "github_token_secret_name" {
  description = "Secrets Manager secret that must hold the drafter's GitHub token. Set the value out-of-band."
  value       = aws_secretsmanager_secret.github_token.name
}
