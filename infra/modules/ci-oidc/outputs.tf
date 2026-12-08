output "plan_role_arn" {
  description = "Role assumed by the deploy workflow's plan job."
  value       = aws_iam_role.plan.arn
}

output "apply_role_arn" {
  description = "Role assumed by the deploy workflow's apply job (environment-gated)."
  value       = aws_iam_role.apply.arn
}

output "workload_boundary_arn" {
  description = "Permissions boundary every workload role must carry."
  value       = aws_iam_policy.workload_boundary.arn
}

output "workload_role_path" {
  description = "IAM path workload roles must use."
  value       = local.workload_path
}
