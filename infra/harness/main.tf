data "aws_caller_identity" "this" {}

locals {
  account_id = data.aws_caller_identity.this.account_id
}

# ---------------------------------------------------------------------------
# Lambda packages
# ---------------------------------------------------------------------------
data "archive_file" "probe" {
  type        = "zip"
  source_dir  = "${path.root}/../../harness/probe"
  output_path = "${path.root}/.build/probe.zip"
  excludes    = ["__pycache__", "__init__.py"]
}

data "archive_file" "target" {
  type        = "zip"
  output_path = "${path.root}/.build/target.zip"
  source {
    filename = "index.py"
    content  = "def handler(event, context):\n    return {}\n"
  }
}

# ---------------------------------------------------------------------------
# Results bucket (raw probe records), written by the probe execution role
# ---------------------------------------------------------------------------
resource "aws_s3_bucket" "results" {
  bucket        = "rev-results-${local.account_id}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "results" {
  bucket                  = aws_s3_bucket.results.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ---------------------------------------------------------------------------
# Lambda execution roles (never used for probing)
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "lambda_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "probe_exec" {
  name               = "rev-probe-exec"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
}

resource "aws_iam_role_policy_attachment" "probe_exec_logs" {
  role       = aws_iam_role.probe_exec.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "probe_exec_results" {
  name = "write-results"
  role = aws_iam_role.probe_exec.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:PutObject"
      Resource = "${aws_s3_bucket.results.arn}/raw/*"
    }]
  })
}

resource "aws_iam_role" "target_exec" {
  name               = "rev-probe-target-exec"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
}

resource "aws_iam_role_policy_attachment" "target_exec_logs" {
  role       = aws_iam_role.target_exec.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

# ---------------------------------------------------------------------------
# What every per-trial test principal is allowed to do (the probes)
# ---------------------------------------------------------------------------
resource "aws_iam_policy" "probe_access" {
  name        = "RevocationProbeAccess"
  description = "Permissions exercised by the revocation probes"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "S3", Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::rev-probe-${local.account_id}-*/*" },
      { Sid = "DynamoDB", Effect = "Allow", Action = "dynamodb:GetItem", Resource = "arn:aws:dynamodb:*:${local.account_id}:table/rev-probe" },
      { Sid = "Lambda", Effect = "Allow", Action = "lambda:InvokeFunction", Resource = "arn:aws:lambda:*:${local.account_id}:function:rev-probe-target" },
      { Sid = "EC2", Effect = "Allow", Action = "ec2:DescribeInstances", Resource = "*" },
      { Sid = "IAM", Effect = "Allow", Action = "iam:ListAccountAliases", Resource = "*" },
      { Sid = "STS", Effect = "Allow", Action = "sts:AssumeRole", Resource = "arn:aws:iam::${local.account_id}:role/rev-*" },
    ]
  })
}

# Target of the sts:AssumeRole probe. Has no permissions of its own.
resource "aws_iam_role" "assume_target" {
  name = "rev-probe-assume-target"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${local.account_id}:root" }
      Action    = "sts:AssumeRole"
      Condition = {
        ArnLike = {
          "aws:PrincipalArn" = [
            "arn:aws:iam::${local.account_id}:user/rev-*",
            "arn:aws:iam::${local.account_id}:role/rev-*",
          ]
        }
      }
    }]
  })
}
