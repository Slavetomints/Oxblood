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
