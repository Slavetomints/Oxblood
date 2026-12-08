# Rules pipeline: CodePipeline V2, triggered by pull requests into main that
# touch rules/candidates/. The builds reject anything not from candidate/<sha>.
#
#   Source -> Validate-and-Test (CodeBuild) -> Approve (human) -> Deploy (CodeBuild)
#
# Separation of duties:
#   - The test project can read corpora and write reports. It cannot write
#     rulesets.
#   - The deploy project is the only principal that can write the rulesets
#     bucket, and it only runs after the manual approval.
#   - Buildspecs are embedded from main at terraform apply time, so the copy in
#     a pull request is never executed.

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  account_id   = data.aws_caller_identity.current.account_id
  partition    = data.aws_partition.current.partition
  region       = data.aws_region.current.region
  boundary_arn = "arn:${local.partition}:iam::${local.account_id}:policy/oxblood/oxblood-workload-boundary"
  harness_key  = "${var.artifact_version}/harness"
  build_image  = "aws/codebuild/amazonlinux-x86_64-standard:5.0"

  common_env = {
    GITHUB_REPO = var.github_repository
    HARNESS_URI = "s3://${var.artifacts_bucket}/${local.harness_key}"
  }
}

# Container only. A fine-grained GitHub token scoped to this repository with
# Contents, Pull requests, and Commit statuses read/write. It is a different
# token from the drafter's: only this one can report the required
# oxblood/rules-pipeline status, so only the pipeline can make a PR mergeable.
resource "aws_secretsmanager_secret" "github_token" {
  name                    = "${var.name}/github-pipeline-token"
  description             = "GitHub token the rules pipeline uses to comment on, approve, and merge candidate PRs."
  recovery_window_in_days = 0
}

resource "aws_codeconnections_connection" "github" {
  name          = "${var.name}-github"
  provider_type = "GitHub"
}

module "artifacts" {
  source        = "../secure-bucket"
  name          = "${var.name}-pipeline-${local.account_id}-${local.region}"
  expire_days   = 7
  force_destroy = true
}

# ---------------------------------------------------------------- IAM

data "aws_iam_policy_document" "assume_codebuild" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["codebuild.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

data "aws_iam_policy_document" "assume_codepipeline" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["codepipeline.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

# Shared by both build roles: logs, pipeline artifacts, the harness binary,
# and the GitHub token.
data "aws_iam_policy_document" "build_common" {
  statement {
    sid     = "Logs"
    actions = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = [
      "${aws_cloudwatch_log_group.check.arn}:*",
      "${aws_cloudwatch_log_group.deploy.arn}:*",
    ]
  }

  statement {
    sid       = "PipelineArtifacts"
    actions   = ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject"]
    resources = ["${module.artifacts.arn}/*"]
  }

  statement {
    sid       = "HarnessBinary"
    actions   = ["s3:GetObject"]
    resources = ["arn:${local.partition}:s3:::${var.artifacts_bucket}/${local.harness_key}"]
  }

  statement {
    sid       = "GithubToken"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.github_token.arn]
  }

  # CodePipeline encrypts artifacts with the AWS-managed aws/s3 key.
  statement {
    sid       = "ArtifactEncryption"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["s3.${local.region}.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "check" {
  source_policy_documents = [data.aws_iam_policy_document.build_common.json]

  statement {
    sid       = "ReadCorpora"
    actions   = ["s3:GetObject"]
    resources = ["${var.corpora_bucket.arn}/*", "${var.samples_bucket.arn}/*"]
  }

  statement {
    sid       = "ListCorpora"
    actions   = ["s3:ListBucket"]
    resources = [var.corpora_bucket.arn, var.samples_bucket.arn]
  }

  statement {
    sid       = "WriteReports"
    actions   = ["s3:PutObject"]
    resources = ["${var.reports_bucket.arn}/*"]
  }

  statement {
    sid       = "RecordReport"
    actions   = ["dynamodb:PutItem"]
    resources = [var.results_table.arn]
  }
}

data "aws_iam_policy_document" "deploy" {
  source_policy_documents = [data.aws_iam_policy_document.build_common.json]

  # The only write path to the live ruleset in the whole system.
  statement {
    sid       = "PublishRuleset"
    actions   = ["s3:PutObject", "s3:GetObject", "s3:GetObjectVersion"]
    resources = ["${var.rulesets_bucket.arn}/${var.ruleset_key}"]
  }
}

data "aws_iam_policy_document" "pipeline" {
  statement {
    sid       = "Artifacts"
    actions   = ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject"]
    resources = ["${module.artifacts.arn}/*"]
  }

  statement {
    sid       = "ArtifactBucket"
    actions   = ["s3:GetBucketVersioning", "s3:GetBucketLocation", "s3:ListBucket"]
    resources = [module.artifacts.arn]
  }

  statement {
    sid       = "UseGithubConnection"
    actions   = ["codeconnections:UseConnection", "codestar-connections:UseConnection"]
    resources = [aws_codeconnections_connection.github.arn]
  }

  statement {
    sid       = "RunBuilds"
    actions   = ["codebuild:StartBuild", "codebuild:BatchGetBuilds"]
    resources = [aws_codebuild_project.check.arn, aws_codebuild_project.deploy.arn]
  }

  statement {
    sid       = "ArtifactEncryption"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["s3.${local.region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "check" {
  name                 = "${var.name}-rules-check"
  path                 = "/oxblood/workload/"
  description          = "Oxblood rules pipeline: validate and test stage."
  assume_role_policy   = data.aws_iam_policy_document.assume_codebuild.json
  permissions_boundary = local.boundary_arn
}

resource "aws_iam_role_policy" "check" {
  name   = "rules-check"
  role   = aws_iam_role.check.id
  policy = data.aws_iam_policy_document.check.json
}

resource "aws_iam_role" "deploy" {
  name                 = "${var.name}-rules-deploy"
  path                 = "/oxblood/workload/"
  description          = "Oxblood rules pipeline: deploy stage. Sole writer of the rulesets bucket."
  assume_role_policy   = data.aws_iam_policy_document.assume_codebuild.json
  permissions_boundary = local.boundary_arn
}

resource "aws_iam_role_policy" "deploy" {
  name   = "rules-deploy"
  role   = aws_iam_role.deploy.id
  policy = data.aws_iam_policy_document.deploy.json
}

resource "aws_iam_role" "pipeline" {
  name                 = "${var.name}-rules-pipeline"
  path                 = "/oxblood/workload/"
  description          = "Oxblood rules pipeline orchestration."
  assume_role_policy   = data.aws_iam_policy_document.assume_codepipeline.json
  permissions_boundary = local.boundary_arn
}

resource "aws_iam_role_policy" "pipeline" {
  name   = "rules-pipeline"
  role   = aws_iam_role.pipeline.id
  policy = data.aws_iam_policy_document.pipeline.json
}

# ---------------------------------------------------------------- CodeBuild

resource "aws_cloudwatch_log_group" "check" {
  name              = "/aws/codebuild/${var.name}-rules-check"
  retention_in_days = var.log_retention_days
}

resource "aws_cloudwatch_log_group" "deploy" {
  name              = "/aws/codebuild/${var.name}-rules-deploy"
  retention_in_days = var.log_retention_days
}

resource "aws_codebuild_project" "check" {
  name          = "${var.name}-rules-check"
  description   = "Safety gate plus true/false positive tests for one candidate rule."
  service_role  = aws_iam_role.check.arn
  build_timeout = 15

  source {
    type      = "CODEPIPELINE"
    buildspec = file("${path.module}/../../../buildspecs/check.yml")
  }

  artifacts {
    type = "CODEPIPELINE"
  }

  environment {
    type         = "LINUX_CONTAINER"
    compute_type = "BUILD_GENERAL1_SMALL"
    image        = local.build_image

    dynamic "environment_variable" {
      for_each = merge(local.common_env, {
        CORPORA_BUCKET = var.corpora_bucket.id
        SAMPLES_BUCKET = var.samples_bucket.id
        REPORTS_BUCKET = var.reports_bucket.id
        RESULTS_TABLE  = var.results_table.name
      })
      content {
        name  = environment_variable.key
        value = environment_variable.value
      }
    }
  }

  logs_config {
    cloudwatch_logs {
      group_name = aws_cloudwatch_log_group.check.name
    }
  }

  depends_on = [aws_iam_role_policy.check]
}

resource "aws_codebuild_project" "deploy" {
  name          = "${var.name}-rules-deploy"
  description   = "Merges an approved candidate and publishes a new ruleset version."
  service_role  = aws_iam_role.deploy.arn
  build_timeout = 10

  source {
    type      = "CODEPIPELINE"
    buildspec = file("${path.module}/../../../buildspecs/deploy.yml")
  }

  artifacts {
    type = "CODEPIPELINE"
  }

  environment {
    type         = "LINUX_CONTAINER"
    compute_type = "BUILD_GENERAL1_SMALL"
    image        = local.build_image

    dynamic "environment_variable" {
      for_each = merge(local.common_env, {
        RULESETS_BUCKET = var.rulesets_bucket.id
        RULESET_KEY     = var.ruleset_key
      })
      content {
        name  = environment_variable.key
        value = environment_variable.value
      }
    }
  }

  logs_config {
    cloudwatch_logs {
      group_name = aws_cloudwatch_log_group.deploy.name
    }
  }

  depends_on = [aws_iam_role_policy.deploy]
}

# ---------------------------------------------------------------- Pipeline

locals {
  # Passed to both builds. The commit is the only input taken from the
  # trigger; the builds look the pull request up from it.
  commit_env = jsonencode([
    { name = "COMMIT_ID", value = "#{SourceVariables.CommitId}", type = "PLAINTEXT" },
  ])
}

resource "aws_codepipeline" "this" {
  name          = "${var.name}-rules"
  role_arn      = aws_iam_role.pipeline.arn
  pipeline_type = "V2"
  # QUEUED: a second candidate waits its turn instead of superseding the one
  # sitting at the approval step.
  execution_mode = "QUEUED"

  artifact_store {
    type     = "S3"
    location = module.artifacts.id
  }

  trigger {
    provider_type = "CodeStarSourceConnection"
    git_configuration {
      source_action_name = "Source"
      pull_request {
        events = ["OPEN", "UPDATED"]
        # For pull requests this filter is the DESTINATION branch. The source
        # branch (candidate/<sha>) is enforced inside the buildspecs.
        branches {
          includes = ["main"]
        }
        file_paths {
          includes = ["rules/candidates/**"]
        }
      }
    }
  }

  stage {
    name = "Source"
    action {
      name             = "Source"
      category         = "Source"
      owner            = "AWS"
      provider         = "CodeStarSourceConnection"
      version          = "1"
      namespace        = "SourceVariables"
      output_artifacts = ["source"]
      configuration = {
        ConnectionArn        = aws_codeconnections_connection.github.arn
        FullRepositoryId     = var.github_repository
        BranchName           = "main"
        OutputArtifactFormat = "CODE_ZIP"
        # Must stay true: with it off, CodePipeline registers no webhook and
        # the pull request trigger never fires. The trigger filter, not this
        # flag, decides which events start the pipeline.
        DetectChanges = "true"
      }
    }
  }

  stage {
    name = "Validate-and-Test"
    action {
      name            = "Gauntlet"
      category        = "Build"
      owner           = "AWS"
      provider        = "CodeBuild"
      version         = "1"
      input_artifacts = ["source"]
      configuration = {
        ProjectName          = aws_codebuild_project.check.name
        EnvironmentVariables = local.commit_env
      }
    }
  }

  stage {
    name = "Approve"
    action {
      name     = "HumanReview"
      category = "Approval"
      owner    = "AWS"
      provider = "Manual"
      version  = "1"
      configuration = {
        CustomData = "Review the candidate rule and its test report on the pull request for commit #{SourceVariables.CommitId} before approving."
      }
    }
  }

  stage {
    name = "Deploy"
    action {
      name            = "Publish"
      category        = "Build"
      owner           = "AWS"
      provider        = "CodeBuild"
      version         = "1"
      input_artifacts = ["source"]
      configuration = {
        ProjectName          = aws_codebuild_project.deploy.name
        EnvironmentVariables = local.commit_env
      }
    }
  }

  depends_on = [aws_iam_role_policy.pipeline]
}
