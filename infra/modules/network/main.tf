# Isolated VPC for the analyzer Lambda.
#
#   - Private subnets only. No internet gateway, no NAT gateway, no default route.
#   - Gateway endpoints (free) for S3 and DynamoDB are the only way out.
#   - Endpoint policies restrict traffic to resources in THIS account, so a
#     compromised analyzer (e.g. a parser bug triggered by a hostile sample)
#     cannot exfiltrate to an attacker-owned bucket or table.
#   - No interface endpoints (each costs ~$7/month/AZ). That means the analyzer
#     cannot reach CloudWatch Logs, STS, Secrets Manager, etc. through the VPC.
#     That is fine: Lambda ships logs and fetches credentials out-of-band
#     through the service, not through the function's ENIs.

data "aws_region" "current" {}
data "aws_caller_identity" "current" {}

data "aws_availability_zones" "available" {
  state = "available"
  # Lambda does not support VPC attachments in use1-az3.
  exclude_zone_ids = ["use1-az3"]
}

locals {
  azs = slice(data.aws_availability_zones.available.names, 0, var.az_count)
}

resource "aws_vpc" "this" {
  cidr_block           = var.cidr_block
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = var.name }
}

# Strip all rules from the default SG so nothing accidentally lands in an
# allow-all group.
resource "aws_default_security_group" "this" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = "${var.name}-default-locked" }
}

resource "aws_subnet" "private" {
  count                   = length(local.azs)
  vpc_id                  = aws_vpc.this.id
  availability_zone       = local.azs[count.index]
  cidr_block              = cidrsubnet(var.cidr_block, 8, count.index)
  map_public_ip_on_launch = false
  tags                    = { Name = "${var.name}-private-${local.azs[count.index]}", tier = "private" }
}

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = "${var.name}-private" }
}

resource "aws_route_table_association" "private" {
  count          = length(aws_subnet.private)
  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private.id
}

data "aws_iam_policy_document" "same_account_only" {
  statement {
    sid       = "SameAccountResourcesOnly"
    actions   = ["*"]
    resources = ["*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:ResourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${data.aws_region.current.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]
  policy            = data.aws_iam_policy_document.same_account_only.json
  tags              = { Name = "${var.name}-s3" }
}

resource "aws_vpc_endpoint" "dynamodb" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${data.aws_region.current.region}.dynamodb"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]
  policy            = data.aws_iam_policy_document.same_account_only.json
  tags              = { Name = "${var.name}-dynamodb" }
}

# Analyzer SG: no ingress; egress HTTPS only to the S3/DynamoDB prefix lists.
resource "aws_security_group" "analyzer" {
  name        = "${var.name}-analyzer"
  description = "Analyzer Lambda: egress to S3 and DynamoDB gateway endpoints only"
  vpc_id      = aws_vpc.this.id
  tags        = { Name = "${var.name}-analyzer" }
}

resource "aws_vpc_security_group_egress_rule" "analyzer_s3" {
  security_group_id = aws_security_group.analyzer.id
  description       = "HTTPS to S3 via gateway endpoint"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  prefix_list_id    = aws_vpc_endpoint.s3.prefix_list_id
}

resource "aws_vpc_security_group_egress_rule" "analyzer_dynamodb" {
  security_group_id = aws_security_group.analyzer.id
  description       = "HTTPS to DynamoDB via gateway endpoint"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  prefix_list_id    = aws_vpc_endpoint.dynamodb.prefix_list_id
}

# Flow logs straight to S3 (no IAM role or CloudWatch ingestion cost).
resource "aws_flow_log" "this" {
  vpc_id                   = aws_vpc.this.id
  traffic_type             = "ALL"
  log_destination_type     = "s3"
  log_destination          = "${var.flow_logs_bucket_arn}/vpc-flow-logs/"
  max_aggregation_interval = 600
  tags                     = { Name = "${var.name}-flow-logs" }
}
