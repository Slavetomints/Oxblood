module "storage" {
  source                = "../../modules/storage"
  sample_retention_days = var.sample_retention_days
}

module "network" {
  source               = "../../modules/network"
  flow_logs_bucket_arn = module.storage.logs_bucket.arn
}

module "analyzer" {
  source            = "../../modules/analyzer"
  artifacts_bucket  = var.artifacts_bucket
  artifact_version  = var.artifact_version
  samples_bucket    = module.storage.samples_bucket
  rulesets_bucket   = module.storage.rulesets_bucket
  results_table     = module.storage.results_table
  subnet_ids        = module.network.private_subnet_ids
  security_group_id = module.network.analyzer_security_group_id
}
