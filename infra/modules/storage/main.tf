data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  # Account + region suffix keeps bucket names globally unique and makes the
  # oxblood-* IAM scoping predictable.
  suffix = "${data.aws_caller_identity.current.account_id}-${data.aws_region.current.region}"
}

# Uploaded suspicious files. Unversioned, short-lived.
module "samples" {
  source        = "../secure-bucket"
  name          = "${var.name}-samples-${local.suffix}"
  expire_days   = var.sample_retention_days
  force_destroy = var.force_destroy
}

# Compiled + serialized YARA-X rulesets. Versioned so every deploy is a
# rollback point; only the pipeline's Deploy stage can write here (enforced on
# the IAM side in later phases).
module "rulesets" {
  source                   = "../secure-bucket"
  name                     = "${var.name}-rulesets-${local.suffix}"
  versioning               = true
  noncurrent_expire_days   = 90
  noncurrent_keep_versions = var.ruleset_noncurrent_keep_versions
  force_destroy            = var.force_destroy
}

# JSON test reports from the rules pipeline.
module "reports" {
  source        = "../secure-bucket"
  name          = "${var.name}-reports-${local.suffix}"
  expire_days   = var.report_retention_days
  force_destroy = var.force_destroy
}

# Private test corpora: goodware (fetched from official releases) and
# synthetic testbed families. Never in git.
module "corpora" {
  source        = "../secure-bucket"
  name          = "${var.name}-corpora-${local.suffix}"
  force_destroy = var.force_destroy
}

# VPC flow logs.
data "aws_iam_policy_document" "flow_log_delivery" {
  statement {
    sid       = "AWSLogDeliveryWrite"
    actions   = ["s3:PutObject"]
    resources = ["arn:aws:s3:::${var.name}-logs-${local.suffix}/vpc-flow-logs/AWSLogs/${data.aws_caller_identity.current.account_id}/*"]
    principals {
      type        = "Service"
      identifiers = ["delivery.logs.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }

  statement {
    sid       = "AWSLogDeliveryAclCheck"
    actions   = ["s3:GetBucketAcl"]
    resources = ["arn:aws:s3:::${var.name}-logs-${local.suffix}"]
    principals {
      type        = "Service"
      identifiers = ["delivery.logs.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

module "logs" {
  source            = "../secure-bucket"
  name              = "${var.name}-logs-${local.suffix}"
  expire_days       = var.log_retention_days
  force_destroy     = var.force_destroy
  extra_policy_json = data.aws_iam_policy_document.flow_log_delivery.json
}

# Single-table design for scan results and rule test reports.
#   pk = SAMPLE#<sha256>      sk = SCAN#<iso8601>     status = MATCHED | UNMATCHED | MALFORMED | TOO_LARGE
#   pk = RULE#<rule_name>     sk = REPORT#<iso8601>   verdict = PASS | FAIL | WARN
# Streams emit NEW_IMAGE; the drafter and notifier subscribe with Lambda event
# filters on status, so report items never wake them. (A table stream supports
# two concurrent Lambda consumers without throttling; we use exactly two.)
#
# Encryption: DynamoDB's default AWS-owned key. A customer-managed KMS key would
# add $1/month plus request charges with no separation-of-duties benefit here.
resource "aws_dynamodb_table" "results" {
  name                        = "${var.name}-results"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "pk"
  range_key                   = "sk"
  stream_enabled              = true
  stream_view_type            = "NEW_IMAGE"
  deletion_protection_enabled = var.table_deletion_protection

  attribute {
    name = "pk"
    type = "S"
  }

  attribute {
    name = "sk"
    type = "S"
  }

  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }

  point_in_time_recovery {
    enabled = true
  }
}
