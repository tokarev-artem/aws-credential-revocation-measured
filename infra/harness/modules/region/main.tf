terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}

variable "account_id" { type = string }
variable "results_bucket" { type = string }
variable "probe_zip" { type = string }
variable "probe_zip_hash" { type = string }
variable "target_zip" { type = string }
variable "target_zip_hash" { type = string }
variable "probe_role_arn" { type = string }
variable "target_role_arn" { type = string }
variable "assume_role_arn" { type = string }

data "aws_region" "this" {}

locals {
  region = data.aws_region.this.region
}

# ---- S3 probe object -------------------------------------------------------
resource "aws_s3_bucket" "probe" {
  bucket        = "rev-probe-${var.account_id}-${local.region}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "probe" {
  bucket                  = aws_s3_bucket.probe.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_object" "probe" {
  bucket  = aws_s3_bucket.probe.id
  key     = "probe.txt"
  content = "ok"
}

# ---- DynamoDB probe item ---------------------------------------------------
resource "aws_dynamodb_table" "probe" {
  name         = "rev-probe"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"

  attribute {
    name = "pk"
    type = "S"
  }
}

resource "aws_dynamodb_table_item" "probe" {
  table_name = aws_dynamodb_table.probe.name
  hash_key   = aws_dynamodb_table.probe.hash_key
  item       = jsonencode({ pk = { S = "probe" } })
}

# ---- Lambda that the probes invoke ----------------------------------------
resource "aws_cloudwatch_log_group" "target" {
  name              = "/aws/lambda/rev-probe-target"
  retention_in_days = 3
}

resource "aws_lambda_function" "target" {
  function_name    = "rev-probe-target"
  role             = var.target_role_arn
  handler          = "index.handler"
  runtime          = "python3.13"
  architectures    = ["arm64"]
  memory_size      = 128
  timeout          = 3
  filename         = var.target_zip
  source_code_hash = var.target_zip_hash
  depends_on       = [aws_cloudwatch_log_group.target]
}

# ---- Probe Lambda ----------------------------------------------------------
resource "aws_cloudwatch_log_group" "probe" {
  name              = "/aws/lambda/rev-probe"
  retention_in_days = 7
}

resource "aws_lambda_function" "probe" {
  function_name    = "rev-probe"
  role             = var.probe_role_arn
  handler          = "handler.handler"
  runtime          = "python3.13"
  architectures    = ["arm64"]
  memory_size      = 512
  timeout          = 900
  filename         = var.probe_zip
  source_code_hash = var.probe_zip_hash

  environment {
    variables = {
      RESULTS_BUCKET  = var.results_bucket
      PROBE_BUCKET    = aws_s3_bucket.probe.bucket
      PROBE_KEY       = aws_s3_object.probe.key
      PROBE_TABLE     = aws_dynamodb_table.probe.name
      PROBE_FUNCTION  = aws_lambda_function.target.function_name
      ASSUME_ROLE_ARN = var.assume_role_arn
    }
  }

  depends_on = [aws_cloudwatch_log_group.probe]
}

output "region" {
  value = local.region
}

output "targets" {
  value = {
    bucket          = aws_s3_bucket.probe.bucket
    key             = aws_s3_object.probe.key
    table           = aws_dynamodb_table.probe.name
    function        = aws_lambda_function.target.function_name
    probe_function  = aws_lambda_function.probe.function_name
    assume_role_arn = var.assume_role_arn
  }
}
