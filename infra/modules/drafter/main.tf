# Drafter Lambda: Ruby, outside the VPC (it needs Bedrock and api.github.com).
#
# It never touches samples. Its inputs are result items from the table stream,
# and its only outputs are a Bedrock call and a pull request. The GitHub token
# it holds can open PRs but cannot merge into the protected base branch.

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  function_name = "${var.name}-drafter"
  account_id    = data.aws_caller_identity.current.account_id
  partition     = data.aws_partition.current.partition
  region        = data.aws_region.current.region
  boundary_arn  = "arn:${local.partition}:iam::${local.account_id}:policy/oxblood/oxblood-workload-boundary"

  # "us.anthropic.claude-x" -> "anthropic.claude-x"
  foundation_model = replace(var.model_id, "/^(us|global)\\./", "")
}

# Container only. The value is a fine-grained GitHub token scoped to this one
# repository (Contents + Pull requests: read/write), set with:
#   aws secretsmanager put-secret-value --secret-id oxblood/github-token --secret-string <token>
# Terraform and CI never see it.
resource "aws_secretsmanager_secret" "github_token" {
  name        = "${var.name}/github-token"
  description = "GitHub token the drafter uses to open candidate rule PRs."
  # Immediate delete so the destroy/redeploy demo can recreate the name.
  recovery_window_in_days = 0
}

data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "this" {
  name                 = local.function_name
  path                 = "/oxblood/workload/"
  description          = "Oxblood drafter Lambda."
  assume_role_policy   = data.aws_iam_policy_document.assume.json
  permissions_boundary = local.boundary_arn
}

data "aws_iam_policy_document" "this" {
  # A cross-region inference profile needs both the profile and the underlying
  # model in whichever region the request is routed to.
  statement {
    sid     = "InvokeDraftingModel"
    actions = ["bedrock:InvokeModel"]
    resources = [
      "arn:${local.partition}:bedrock:${local.region}:${local.account_id}:inference-profile/${var.model_id}",
      "arn:${local.partition}:bedrock:*::foundation-model/${local.foundation_model}*",
    ]
  }

  statement {
    sid       = "ReadGithubToken"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.github_token.arn]
  }

  statement {
    sid = "ReadResultsStream"
    actions = [
      "dynamodb:DescribeStream", "dynamodb:GetRecords", "dynamodb:GetShardIterator",
    ]
    resources = [var.results_stream_arn]
  }

  # ListStreams does not support resource-level scoping.
  statement {
    sid       = "ListStreams"
    actions   = ["dynamodb:ListStreams"]
    resources = ["*"]
  }

  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.this.arn}:*"]
  }
}

resource "aws_iam_role_policy" "this" {
  name   = "drafter"
  role   = aws_iam_role.this.id
  policy = data.aws_iam_policy_document.this.json
}

resource "aws_cloudwatch_log_group" "this" {
  name              = "/aws/lambda/${local.function_name}"
  retention_in_days = var.log_retention_days
}

resource "aws_lambda_function" "this" {
  function_name = local.function_name
  description   = "Drafts candidate YARA-X rules with Bedrock and opens PRs."
  role          = aws_iam_role.this.arn

  s3_bucket     = var.artifacts_bucket
  s3_key        = "${var.artifact_version}/drafter.zip"
  runtime       = "ruby4.0"
  handler       = "handler.handler"
  architectures = ["arm64"]

  memory_size = 256
  timeout     = 120

  environment {
    variables = {
      BEDROCK_MODEL_ID       = var.model_id
      GITHUB_REPO            = var.github_repository
      GITHUB_TOKEN_SECRET_ID = aws_secretsmanager_secret.github_token.name
      BASE_BRANCH            = var.base_branch
    }
  }

  depends_on = [aws_iam_role_policy.this, aws_cloudwatch_log_group.this]
}

resource "aws_lambda_event_source_mapping" "results" {
  event_source_arn  = var.results_stream_arn
  function_name     = aws_lambda_function.this.arn
  starting_position = "LATEST"
  batch_size        = 1

  # A poison record is retried twice and then dropped, so it cannot block the
  # shard or run up Bedrock spend.
  maximum_retry_attempts        = 2
  maximum_record_age_in_seconds = 3600

  filter_criteria {
    filter {
      pattern = jsonencode({
        eventName = ["INSERT"]
        dynamodb  = { NewImage = { status = { S = ["UNMATCHED"] } } }
      })
    }
  }
}
