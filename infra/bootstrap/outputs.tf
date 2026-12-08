output "state_bucket" {
  description = "Terraform state bucket (set as GitHub variable TF_STATE_BUCKET)."
  value       = module.state.id
}

output "artifacts_bucket" {
  description = "Artifacts bucket (set as GitHub variable ARTIFACTS_BUCKET)."
  value       = module.artifacts.id
}

output "plan_role_arn" {
  description = "Set as GitHub variable AWS_PLAN_ROLE_ARN."
  value       = module.ci_oidc.plan_role_arn
}

output "apply_role_arn" {
  description = "Set as GitHub variable AWS_APPLY_ROLE_ARN."
  value       = module.ci_oidc.apply_role_arn
}

output "workload_boundary_arn" {
  description = "Permissions boundary for workload roles (consumed by the dev stack)."
  value       = module.ci_oidc.workload_boundary_arn
}
