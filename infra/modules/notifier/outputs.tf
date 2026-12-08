output "function_name" {
  description = "Notifier function name."
  value       = aws_lambda_function.this.function_name
}

output "webhook_secret_name" {
  description = "Secrets Manager secret that must hold the Discord webhook URL. Set the value out-of-band."
  value       = aws_secretsmanager_secret.webhook.name
}
