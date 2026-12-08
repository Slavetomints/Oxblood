output "buckets" {
  description = "Bucket names."
  value = {
    samples  = module.storage.samples_bucket.id
    rulesets = module.storage.rulesets_bucket.id
    reports  = module.storage.reports_bucket.id
    corpora  = module.storage.corpora_bucket.id
    logs     = module.storage.logs_bucket.id
  }
}

output "results_table" {
  description = "Results table name and stream ARN."
  value       = module.storage.results_table
}

output "network" {
  description = "Analyzer network placement."
  value = {
    vpc_id             = module.network.vpc_id
    private_subnet_ids = module.network.private_subnet_ids
    analyzer_sg_id     = module.network.analyzer_security_group_id
  }
}

output "analyzer_function" {
  description = "Analyzer Lambda function name."
  value       = module.analyzer.function_name
}

output "drafter" {
  description = "Drafter function and the secret that must hold its GitHub token."
  value = {
    function_name = module.drafter.function_name
    token_secret  = module.drafter.github_token_secret_name
  }
}

output "rules_pipeline" {
  description = "Rules pipeline, its GitHub connection (authorize once in the console), and its token secret."
  value = {
    name              = module.rules_pipeline.pipeline_name
    connection_arn    = module.rules_pipeline.connection_arn
    connection_status = module.rules_pipeline.connection_status
    token_secret      = module.rules_pipeline.github_token_secret_name
  }
}

output "notifier" {
  description = "Notifier function and the secret that must hold the Discord webhook URL."
  value = {
    function_name  = module.notifier.function_name
    webhook_secret = module.notifier.webhook_secret_name
  }
}
