# Notifier Lambda: Ruby, outside the VPC (it needs discord.com).
#
# Two event sources:
#   - the results table stream, filtered to status = MATCHED
#   - EventBridge, for rules pipeline state changes and the approval step
# It can read the webhook secret and the stream. It cannot read samples,
# rulesets, or anything else.

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  function_name = "${var.name}-notifier"
  boundary_arn  = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:policy/oxblood/oxblood-workload-boundary"
}

# Container only. Set the value with:
#   aws secretsmanager put-secret-value --secret-id oxblood/discord-webhook --secret-string <url>
resource "aws_secretsmanager_secret" "webhook" {
  name                    = "${var.name}/discord-webhook"
  description             = "Discord webhook URL for Oxblood notifications."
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
  description          = "Oxblood notifier Lambda."
  assume_role_policy   = data.aws_iam_policy_document.assume.json
  permissions_boundary = local.boundary_arn
}

data "aws_iam_policy_document" "this" {
  statement {
    sid       = "ReadWebhook"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.webhook.arn]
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
  name   = "notifier"
  role   = aws_iam_role.this.id
  policy = data.aws_iam_policy_document.this.json
}

resource "aws_cloudwatch_log_group" "this" {
  name              = "/aws/lambda/${local.function_name}"
  retention_in_days = var.log_retention_days
}

resource "aws_lambda_function" "this" {
  function_name = local.function_name
  description   = "Posts rule matches and rules pipeline events to Discord."
  role          = aws_iam_role.this.arn

  s3_bucket     = var.artifacts_bucket
  s3_key        = "${var.artifact_version}/notifier.zip"
  runtime       = "ruby4.0"
  handler       = "handler.handler"
  architectures = ["arm64"]

  memory_size = 256
  timeout     = 30

  environment {
    variables = {
      DISCORD_WEBHOOK_SECRET_ID = aws_secretsmanager_secret.webhook.name
      GITHUB_REPO               = var.github_repository
    }
  }

  depends_on = [aws_iam_role_policy.this, aws_cloudwatch_log_group.this]
}

resource "aws_lambda_event_source_mapping" "results" {
  event_source_arn  = var.results_stream_arn
  function_name     = aws_lambda_function.this.arn
  starting_position = "LATEST"
  batch_size        = 10

  maximum_retry_attempts        = 2
  maximum_record_age_in_seconds = 3600

  filter_criteria {
    filter {
      pattern = jsonencode({
        eventName = ["INSERT"]
        dynamodb  = { NewImage = { status = { S = ["MATCHED"] } } }
      })
    }
  }
}

resource "aws_cloudwatch_event_rule" "pipeline" {
  name        = "${var.name}-rules-pipeline-events"
  description = "Rules pipeline execution results and approval requests."
  event_pattern = jsonencode({
    source      = ["aws.codepipeline"]
    detail-type = ["CodePipeline Pipeline Execution State Change", "CodePipeline Action Execution State Change"]
    detail      = { pipeline = [var.pipeline_name] }
  })
}

resource "aws_cloudwatch_event_target" "pipeline" {
  rule = aws_cloudwatch_event_rule.pipeline.name
  arn  = aws_lambda_function.this.arn
}

resource "aws_lambda_permission" "events" {
  statement_id  = "AllowPipelineEvents"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.this.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.pipeline.arn
}
