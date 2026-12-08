output "pipeline_name" {
  description = "Rules pipeline name."
  value       = aws_codepipeline.this.name
}

output "connection_arn" {
  description = "GitHub connection ARN. Starts PENDING; authorize it once in the console."
  value       = aws_codeconnections_connection.github.arn
}

output "connection_status" {
  description = "GitHub connection status (PENDING until authorized, then AVAILABLE)."
  value       = aws_codeconnections_connection.github.connection_status
}

output "github_token_secret_name" {
  description = "Secrets Manager secret that must hold the pipeline's GitHub token. Set the value out-of-band."
  value       = aws_secretsmanager_secret.github_token.name
}
