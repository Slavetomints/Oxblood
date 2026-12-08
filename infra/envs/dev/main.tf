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

module "drafter" {
  source             = "../../modules/drafter"
  artifacts_bucket   = var.artifacts_bucket
  artifact_version   = var.artifact_version
  results_stream_arn = module.storage.results_table.stream_arn
  github_repository  = var.github_repository
  model_id           = var.drafter_model_id
}

module "rules_pipeline" {
  source            = "../../modules/rules-pipeline"
  github_repository = var.github_repository
  artifacts_bucket  = var.artifacts_bucket
  artifact_version  = var.artifact_version
  samples_bucket    = module.storage.samples_bucket
  corpora_bucket    = module.storage.corpora_bucket
  reports_bucket    = module.storage.reports_bucket
  rulesets_bucket   = module.storage.rulesets_bucket
  results_table     = module.storage.results_table
}

module "notifier" {
  source             = "../../modules/notifier"
  artifacts_bucket   = var.artifacts_bucket
  artifact_version   = var.artifact_version
  results_stream_arn = module.storage.results_table.stream_arn
  pipeline_name      = module.rules_pipeline.pipeline_name
  github_repository  = var.github_repository
}
