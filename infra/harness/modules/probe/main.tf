# Probe Lambda only, for a second "probe pool" account. It probes resources in
# the target account using the target-account test credentials it is handed, so
# where it runs doesn't matter - it just adds Lambda concurrency.
terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}

variable "target_account_id" { type = string }
variable "results_bucket" { type = string }
variable "probe_zip" { type = string }
variable "probe_zip_hash" { type = string }
variable "probe_role_arn" { type = string }
variable "assume_role_arn" { type = string }

data "aws_region" "this" {}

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
      PROBE_BUCKET    = "rev-probe-${var.target_account_id}-${data.aws_region.this.region}"
      PROBE_KEY       = "probe.txt"
      PROBE_TABLE     = "rev-probe"
      PROBE_FUNCTION  = "arn:aws:lambda:${data.aws_region.this.region}:${var.target_account_id}:function:rev-probe-target"
      ASSUME_ROLE_ARN = var.assume_role_arn
    }
  }

  depends_on = [aws_cloudwatch_log_group.probe]
}
