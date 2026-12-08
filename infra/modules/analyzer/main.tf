# Analyzer Lambda: Rust on arm64, inside the isolated VPC.
#
# The role can read samples, read the ruleset, and put result items. Nothing
# else. It has no route to anything but the S3 and DynamoDB gateway endpoints,
# so even those permissions only work against this account's resources.

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  function_name = "${var.name}-analyzer"
  # Created by bootstrap. The apply role can only create roles that carry it.
  boundary_arn = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:policy/oxblood/oxblood-workload-boundary"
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
  description          = "Oxblood analyzer Lambda."
  assume_role_policy   = data.aws_iam_policy_document.assume.json
  permissions_boundary = local.boundary_arn
}

data "aws_iam_policy_document" "this" {
  statement {
    sid       = "ReadSamples"
    actions   = ["s3:GetObject"]
    resources = ["${var.samples_bucket.arn}/*"]
  }

  statement {
    sid       = "ReadRuleset"
    actions   = ["s3:GetObject", "s3:GetObjectVersion"]
    resources = ["${var.rulesets_bucket.arn}/${var.ruleset_key}"]
  }

  # Without ListBucket a missing ruleset comes back as 403 instead of
  # NoSuchKey, and the analyzer could not tell "no rules yet" from "denied".
  statement {
    sid       = "ListRulesets"
    actions   = ["s3:ListBucket"]
    resources = [var.rulesets_bucket.arn]
  }

  statement {
    sid       = "WriteResults"
    actions   = ["dynamodb:PutItem"]
    resources = [var.results_table.arn]
  }

  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.this.arn}:*"]
  }

  # Lambda manages the function's ENIs with the execution role. These actions
  # do not support resource-level scoping.
  statement {
    sid = "VpcNetworkInterfaces"
    actions = [
      "ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces", "ec2:DeleteNetworkInterface",
      "ec2:AssignPrivateIpAddresses", "ec2:UnassignPrivateIpAddresses",
      "ec2:DescribeSubnets", "ec2:DescribeSecurityGroups", "ec2:DescribeVpcs",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "this" {
  name   = "analyzer"
  role   = aws_iam_role.this.id
  policy = data.aws_iam_policy_document.this.json
}

resource "aws_cloudwatch_log_group" "this" {
  name              = "/aws/lambda/${local.function_name}"
  retention_in_days = var.log_retention_days
}

resource "aws_lambda_function" "this" {
  function_name = local.function_name
  description   = "Static features + YARA-X scan of uploaded samples."
  role          = aws_iam_role.this.arn

  # Built by scripts/build-artifacts.sh, uploaded by deploy.yml under the SHA.
  s3_bucket     = var.artifacts_bucket
  s3_key        = "${var.artifact_version}/analyzer.zip"
  runtime       = "provided.al2023"
  handler       = "bootstrap"
  architectures = ["arm64"]

  memory_size = var.memory_mb
  timeout     = var.timeout_seconds

  vpc_config {
    subnet_ids         = var.subnet_ids
    security_group_ids = [var.security_group_id]
  }

  environment {
    variables = {
      RESULTS_TABLE    = var.results_table.name
      RULESETS_BUCKET  = var.rulesets_bucket.id
      RULESET_KEY      = var.ruleset_key
      MAX_SAMPLE_BYTES = tostring(var.max_sample_bytes)
      # Account-based DynamoDB endpoints are not covered by the gateway
      # endpoint's prefix list; force the regional endpoint.
      AWS_ACCOUNT_ID_ENDPOINT_MODE = "disabled"
    }
  }

  depends_on = [aws_iam_role_policy.this, aws_cloudwatch_log_group.this]
}

resource "aws_lambda_permission" "s3" {
  statement_id   = "AllowSamplesBucket"
  action         = "lambda:InvokeFunction"
  function_name  = aws_lambda_function.this.function_name
  principal      = "s3.amazonaws.com"
  source_arn     = var.samples_bucket.arn
  source_account = data.aws_caller_identity.current.account_id
}

resource "aws_s3_bucket_notification" "samples" {
  bucket = var.samples_bucket.id

  lambda_function {
    lambda_function_arn = aws_lambda_function.this.arn
    events              = ["s3:ObjectCreated:*"]
  }

  depends_on = [aws_lambda_permission.s3]
}
