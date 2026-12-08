# GitHub Actions -> AWS via OIDC. No long-lived keys.
#
# Two roles:
#   plan  : trusted for pushes to main (sub = repo:<owner>@<id>/<repo>@<id>:ref:refs/heads/main).
#           Read-only plus state read/write (lockfile) and artifact upload.
#   apply : trusted for the GitHub Environment (sub = repo:<repo>:environment:<env>).
#           When a job declares `environment:`, GitHub replaces the ref in the
#           sub claim with the environment name, so a ref-based trust would
#           never match. The environment's deployment-branch policy (main only)
#           plus its required reviewer is what ties apply back to main.
#
# Privilege escalation guard: apply may only create/modify IAM roles under the
# /oxblood/workload/ path, and only if they carry the workload permissions
# boundary. It cannot touch the boundary, the CI roles, or the state bucket's
# policy.

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  region     = data.aws_region.current.region
  oidc_host  = "token.actions.githubusercontent.com"

  oidc_provider_arn = var.create_oidc_provider ? aws_iam_openid_connect_provider.github[0].arn : data.aws_iam_openid_connect_provider.github[0].arn

  # GitHub issues immutable OIDC subjects for this repository: the owner and
  # repository carry their numeric IDs ("repo:owner@123/name@456:..."). A
  # renamed or re-registered account or repo therefore cannot inherit the trust.
  owner          = split("/", var.github_repository)[0]
  repo           = split("/", var.github_repository)[1]
  subject_prefix = "repo:${local.owner}@${var.github_owner_id}/${local.repo}@${var.github_repository_id}"

  ci_path       = "/oxblood/ci/"
  workload_path = "/oxblood/workload/"

  workload_role_arn_pattern = "arn:${local.partition}:iam::${local.account_id}:role${local.workload_path}*"
  boundary_arn              = "arn:${local.partition}:iam::${local.account_id}:policy/oxblood/oxblood-workload-boundary"
}

resource "aws_iam_openid_connect_provider" "github" {
  count          = var.create_oidc_provider ? 1 : 0
  url            = "https://${local.oidc_host}"
  client_id_list = ["sts.amazonaws.com"]
  # AWS validates GitHub's OIDC endpoint against its own trusted CA store, so no
  # thumbprint pinning is needed.
}

data "aws_iam_openid_connect_provider" "github" {
  count = var.create_oidc_provider ? 0 : 1
  url   = "https://${local.oidc_host}"
}

# ---------------------------------------------------------------- boundary

data "aws_iam_policy_document" "workload_boundary" {
  # Upper bound for every workload role (Lambdas, CodeBuild, CodePipeline,
  # EventBridge). Each role still gets its own least-privilege inline policy;
  # this only caps what a role created by the apply role could ever do.
  statement {
    sid    = "WorkloadServices"
    effect = "Allow"
    actions = [
      "s3:GetObject", "s3:GetObjectVersion", "s3:PutObject", "s3:ListBucket",
      "s3:GetBucketLocation", "s3:GetBucketVersioning", "s3:GetBucketAcl",
      "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:Query",
      "dynamodb:DescribeStream", "dynamodb:GetRecords", "dynamodb:GetShardIterator", "dynamodb:ListStreams",
      "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
      "bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream",
      "codebuild:StartBuild", "codebuild:BatchGetBuilds", "codebuild:CreateReportGroup",
      "codebuild:CreateReport", "codebuild:UpdateReport", "codebuild:BatchPutTestCases",
      "codepipeline:GetPipelineState", "codepipeline:GetPipelineExecution",
      "codeconnections:UseConnection", "codestar-connections:UseConnection",
      "lambda:InvokeFunction",
      "sqs:SendMessage",
      "ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces", "ec2:DeleteNetworkInterface",
      "ec2:AssignPrivateIpAddresses", "ec2:UnassignPrivateIpAddresses",
      "ec2:DescribeSubnets", "ec2:DescribeSecurityGroups", "ec2:DescribeVpcs",
      "xray:PutTraceSegments", "xray:PutTelemetryRecords",
      # CodePipeline artifact stores default to the AWS-managed aws/s3 KMS key.
      "kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "ProjectSecretsOnly"
    effect    = "Allow"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = ["arn:${local.partition}:secretsmanager:${local.region}:${local.account_id}:secret:oxblood/*"]
  }

  statement {
    sid    = "NeverIdentityOrAccount"
    effect = "Deny"
    actions = [
      "iam:*", "sts:AssumeRole", "organizations:*", "account:*",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "workload_boundary" {
  name        = "oxblood-workload-boundary"
  path        = "/oxblood/"
  description = "Permissions boundary required on every Oxblood workload role."
  policy      = data.aws_iam_policy_document.workload_boundary.json
}

# ---------------------------------------------------------------- trust

data "aws_iam_policy_document" "trust_plan" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [local.oidc_provider_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "${local.oidc_host}:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "${local.oidc_host}:sub"
      values   = ["${local.subject_prefix}:ref:refs/heads/main"]
    }
  }
}

data "aws_iam_policy_document" "trust_apply" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [local.oidc_provider_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "${local.oidc_host}:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "${local.oidc_host}:sub"
      values   = ["${local.subject_prefix}:environment:${var.deploy_environment}"]
    }
  }
}

# ---------------------------------------------------------------- plan role

resource "aws_iam_role" "plan" {
  name                 = "oxblood-gha-plan"
  path                 = local.ci_path
  description          = "GitHub Actions: terraform plan + artifact upload (main branch only)."
  assume_role_policy   = data.aws_iam_policy_document.trust_plan.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy_attachment" "plan_readonly" {
  role       = aws_iam_role.plan.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/ReadOnlyAccess"
}

data "aws_iam_policy_document" "plan" {
  statement {
    sid       = "StateReadWrite"
    actions   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
    resources = ["${var.state_bucket_arn}/*"]
  }

  statement {
    sid       = "ArtifactUpload"
    actions   = ["s3:PutObject"]
    resources = ["${var.artifacts_bucket_arn}/*"]
  }

  # ReadOnlyAccess is broad. Plan never needs object contents or secret values,
  # so carve out data-plane reads: sample bytes, scan results, secrets.
  statement {
    sid           = "DenyDataPlaneObjectReads"
    effect        = "Deny"
    actions       = ["s3:GetObject", "s3:GetObjectVersion"]
    not_resources = ["${var.state_bucket_arn}/*", "${var.artifacts_bucket_arn}/*"]
  }

  statement {
    sid    = "DenySecretsAndItems"
    effect = "Deny"
    actions = [
      "secretsmanager:GetSecretValue",
      "ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath",
      "dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:Scan",
      "dynamodb:GetRecords",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "plan" {
  name   = "plan"
  role   = aws_iam_role.plan.id
  policy = data.aws_iam_policy_document.plan.json
}

# ---------------------------------------------------------------- apply role

resource "aws_iam_role" "apply" {
  name                 = "oxblood-gha-apply"
  path                 = local.ci_path
  description          = "GitHub Actions: terraform apply (environment ${var.deploy_environment}, reviewer-gated)."
  assume_role_policy   = data.aws_iam_policy_document.trust_apply.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy_attachment" "apply_readonly" {
  role       = aws_iam_role.apply.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/ReadOnlyAccess"
}

data "aws_iam_policy_document" "apply" {
  statement {
    sid       = "StateReadWrite"
    actions   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
    resources = ["${var.state_bucket_arn}/*"]
  }

  # Service writes, scoped to oxblood-* names wherever the service supports it.
  # Bucket configuration plus the object writes/deletes Terraform needs
  # (force_destroy empties versioned buckets). Reads come from ReadOnlyAccess,
  # minus the data-plane carve-out below.
  statement {
    sid = "ProjectBucketConfig"
    actions = [
      "s3:CreateBucket", "s3:DeleteBucket",
      "s3:PutBucket*", "s3:DeleteBucket*",
      "s3:PutLifecycleConfiguration", "s3:PutEncryptionConfiguration",
      "s3:PutAccelerateConfiguration",
    ]
    resources = ["arn:${local.partition}:s3:::oxblood-*"]
  }

  statement {
    sid = "ProjectObjectWrites"
    actions = [
      "s3:PutObject", "s3:PutObjectTagging",
      "s3:DeleteObject", "s3:DeleteObjectVersion",
    ]
    resources = ["arn:${local.partition}:s3:::oxblood-*/*"]
  }

  statement {
    sid     = "ProjectTables"
    actions = ["dynamodb:*"]
    resources = [
      "arn:${local.partition}:dynamodb:${local.region}:${local.account_id}:table/oxblood-*",
      "arn:${local.partition}:dynamodb:${local.region}:${local.account_id}:table/oxblood-*/*",
    ]
  }

  statement {
    sid     = "ProjectCompute"
    actions = ["lambda:*", "codebuild:*", "codepipeline:*", "sqs:*", "events:*", "secretsmanager:*"]
    resources = [
      "arn:${local.partition}:lambda:${local.region}:${local.account_id}:function:oxblood-*",
      "arn:${local.partition}:lambda:${local.region}:${local.account_id}:event-source-mapping:*",
      "arn:${local.partition}:codebuild:${local.region}:${local.account_id}:project/oxblood-*",
      "arn:${local.partition}:codebuild:${local.region}:${local.account_id}:report-group/oxblood-*",
      "arn:${local.partition}:codepipeline:${local.region}:${local.account_id}:oxblood-*",
      "arn:${local.partition}:sqs:${local.region}:${local.account_id}:oxblood-*",
      "arn:${local.partition}:events:${local.region}:${local.account_id}:rule/oxblood-*",
      "arn:${local.partition}:secretsmanager:${local.region}:${local.account_id}:secret:oxblood/*",
    ]
  }

  # Event source mappings are created against the function but authorized
  # against "*" for create/list.
  statement {
    sid = "EventSourceMappings"
    actions = [
      "lambda:CreateEventSourceMapping", "lambda:ListEventSourceMappings",
      "lambda:GetEventSourceMapping",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "Logs"
    actions   = ["logs:*"]
    resources = ["arn:${local.partition}:logs:${local.region}:${local.account_id}:log-group:*"]
  }

  statement {
    sid = "LogsDescribe"
    actions = [
      "logs:DescribeLogGroups", "logs:ListTagsForResource", "logs:TagResource", "logs:UntagResource",
      "logs:CreateLogDelivery", "logs:DeleteLogDelivery", "logs:GetLogDelivery", "logs:ListLogDeliveries",
      "logs:UpdateLogDelivery",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "CodeConnections"
    actions   = ["codeconnections:*", "codestar-connections:*"]
    resources = ["*"]
  }

  # Networking for the analyzer VPC. EC2 resource-level scoping by name is not
  # practical; instance launches are explicitly excluded below.
  statement {
    sid = "Network"
    actions = [
      "ec2:CreateVpc", "ec2:DeleteVpc", "ec2:ModifyVpcAttribute",
      "ec2:CreateSubnet", "ec2:DeleteSubnet", "ec2:ModifySubnetAttribute",
      "ec2:CreateRouteTable", "ec2:DeleteRouteTable", "ec2:AssociateRouteTable", "ec2:DisassociateRouteTable",
      "ec2:CreateRoute", "ec2:DeleteRoute",
      "ec2:CreateSecurityGroup", "ec2:DeleteSecurityGroup",
      "ec2:AuthorizeSecurityGroupIngress", "ec2:AuthorizeSecurityGroupEgress",
      "ec2:RevokeSecurityGroupIngress", "ec2:RevokeSecurityGroupEgress",
      "ec2:UpdateSecurityGroupRuleDescriptionsEgress", "ec2:UpdateSecurityGroupRuleDescriptionsIngress",
      "ec2:CreateVpcEndpoint", "ec2:DeleteVpcEndpoints", "ec2:ModifyVpcEndpoint",
      "ec2:CreateFlowLogs", "ec2:DeleteFlowLogs",
      "ec2:CreateTags", "ec2:DeleteTags",
      "ec2:CreateNetworkInterface", "ec2:DeleteNetworkInterface", "ec2:CreateNetworkInterfacePermission",
    ]
    resources = ["*"]
  }

  # IAM: only workload roles, only with the boundary attached.
  statement {
    sid = "CreateBoundedWorkloadRoles"
    actions = [
      "iam:CreateRole", "iam:PutRolePermissionsBoundary",
      "iam:PutRolePolicy", "iam:AttachRolePolicy", "iam:DetachRolePolicy",
    ]
    resources = [local.workload_role_arn_pattern]
    condition {
      test     = "StringEquals"
      variable = "iam:PermissionsBoundary"
      values   = [local.boundary_arn]
    }
  }

  statement {
    sid = "ManageWorkloadRoles"
    actions = [
      "iam:DeleteRole", "iam:DeleteRolePolicy", "iam:UpdateRole", "iam:UpdateRoleDescription",
      "iam:UpdateAssumeRolePolicy", "iam:TagRole", "iam:UntagRole",
    ]
    resources = [local.workload_role_arn_pattern]
  }

  statement {
    sid       = "PassWorkloadRoles"
    actions   = ["iam:PassRole"]
    resources = [local.workload_role_arn_pattern]
    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values = [
        "lambda.amazonaws.com", "codebuild.amazonaws.com", "codepipeline.amazonaws.com",
        "events.amazonaws.com", "vpc-flow-logs.amazonaws.com",
      ]
    }
  }

  statement {
    sid    = "GuardRails"
    effect = "Deny"
    actions = [
      "iam:DeleteRolePermissionsBoundary",
      "iam:CreatePolicyVersion", "iam:DeletePolicy", "iam:SetDefaultPolicyVersion",
      "iam:CreateUser", "iam:CreateAccessKey", "iam:CreateLoginProfile",
      "iam:CreateOpenIDConnectProvider", "iam:UpdateOpenIDConnectProviderThumbprint",
      "ec2:RunInstances",
      # Apply manages secret containers; values are set out-of-band and never read by CI.
      "secretsmanager:GetSecretValue",
    ]
    resources = ["*"]
  }

  statement {
    sid           = "DenyDataPlaneObjectReads"
    effect        = "Deny"
    actions       = ["s3:GetObject", "s3:GetObjectVersion"]
    not_resources = ["${var.state_bucket_arn}/*", "${var.artifacts_bucket_arn}/*"]
  }

  statement {
    sid    = "DenyItemReads"
    effect = "Deny"
    actions = [
      "dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:Scan",
      "dynamodb:GetRecords",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "ProtectStateAndArtifactsBuckets"
    effect = "Deny"
    actions = [
      "s3:DeleteBucket", "s3:PutBucketPolicy", "s3:DeleteBucketPolicy",
      "s3:PutBucketVersioning", "s3:PutLifecycleConfiguration", "s3:PutBucketPublicAccessBlock",
    ]
    resources = [var.state_bucket_arn, var.artifacts_bucket_arn]
  }
}

resource "aws_iam_role_policy" "apply" {
  name   = "apply"
  role   = aws_iam_role.apply.id
  policy = data.aws_iam_policy_document.apply.json
}
