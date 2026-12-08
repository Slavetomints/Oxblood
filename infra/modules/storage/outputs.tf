output "samples_bucket" {
  description = "Samples bucket name and ARN."
  value       = { id = module.samples.id, arn = module.samples.arn }
}

output "rulesets_bucket" {
  description = "Compiled rulesets bucket name and ARN."
  value       = { id = module.rulesets.id, arn = module.rulesets.arn }
}

output "reports_bucket" {
  description = "Rule test reports bucket name and ARN."
  value       = { id = module.reports.id, arn = module.reports.arn }
}

output "corpora_bucket" {
  description = "Private test corpora bucket name and ARN."
  value       = { id = module.corpora.id, arn = module.corpora.arn }
}

output "logs_bucket" {
  description = "Logs bucket name and ARN."
  value       = { id = module.logs.id, arn = module.logs.arn }
}

output "results_table" {
  description = "Results table name, ARN, and stream ARN."
  value = {
    name       = aws_dynamodb_table.results.name
    arn        = aws_dynamodb_table.results.arn
    stream_arn = aws_dynamodb_table.results.stream_arn
  }
}
