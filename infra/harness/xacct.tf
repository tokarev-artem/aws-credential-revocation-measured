# Second probe pool in revocation-xacct (its own Lambda concurrency limit).

variable "xacct_profile" {
  type    = string
  default = "revocation-xacct"
}

provider "aws" {
  alias   = "x_eu_central_1"
  profile = var.xacct_profile
  region  = "eu-central-1"
  default_tags { tags = local.default_tags.tags }
}

provider "aws" {
  alias   = "x_us_east_1"
  profile = var.xacct_profile
  region  = "us-east-1"
  default_tags { tags = local.default_tags.tags }
}

provider "aws" {
  alias   = "x_us_west_2"
  profile = var.xacct_profile
  region  = "us-west-2"
  default_tags { tags = local.default_tags.tags }
}

provider "aws" {
  alias   = "x_eu_west_2"
  profile = var.xacct_profile
  region  = "eu-west-2"
  default_tags { tags = local.default_tags.tags }
}

provider "aws" {
  alias   = "x_ap_southeast_1"
  profile = var.xacct_profile
  region  = "ap-southeast-1"
  default_tags { tags = local.default_tags.tags }
}

provider "aws" {
  alias   = "x_sa_east_1"
  profile = var.xacct_profile
  region  = "sa-east-1"
  default_tags { tags = local.default_tags.tags }
}

data "aws_caller_identity" "xacct" {
  provider = aws.x_eu_central_1
}

resource "aws_iam_role" "xacct_probe_exec" {
  provider           = aws.x_eu_central_1
  name               = "rev-probe-exec"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
}

resource "aws_iam_role_policy_attachment" "xacct_probe_exec_logs" {
  provider   = aws.x_eu_central_1
  role       = aws_iam_role.xacct_probe_exec.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "xacct_probe_exec_results" {
  provider = aws.x_eu_central_1
  name     = "write-results"
  role     = aws_iam_role.xacct_probe_exec.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:PutObject"
      Resource = "${aws_s3_bucket.results.arn}/raw/*"
    }]
  })
}

# Let the xacct probe role write raw results into the target account's bucket.
resource "aws_s3_bucket_policy" "results" {
  bucket = aws_s3_bucket.results.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "XacctProbeWrites"
      Effect    = "Allow"
      Principal = { AWS = aws_iam_role.xacct_probe_exec.arn }
      Action    = "s3:PutObject"
      Resource  = "${aws_s3_bucket.results.arn}/raw/*"
    }]
  })
}

locals {
  xacct_inputs = {
    target_account_id = local.account_id
    results_bucket    = aws_s3_bucket.results.bucket
    probe_zip         = data.archive_file.probe.output_path
    probe_zip_hash    = data.archive_file.probe.output_base64sha256
    probe_role_arn    = aws_iam_role.xacct_probe_exec.arn
    assume_role_arn   = aws_iam_role.assume_target.arn
  }
}

module "x_eu_central_1" {
  source            = "./modules/probe"
  providers         = { aws = aws.x_eu_central_1 }
  target_account_id = local.xacct_inputs.target_account_id
  results_bucket    = local.xacct_inputs.results_bucket
  probe_zip         = local.xacct_inputs.probe_zip
  probe_zip_hash    = local.xacct_inputs.probe_zip_hash
  probe_role_arn    = local.xacct_inputs.probe_role_arn
  assume_role_arn   = local.xacct_inputs.assume_role_arn
}

module "x_us_east_1" {
  source            = "./modules/probe"
  providers         = { aws = aws.x_us_east_1 }
  target_account_id = local.xacct_inputs.target_account_id
  results_bucket    = local.xacct_inputs.results_bucket
  probe_zip         = local.xacct_inputs.probe_zip
  probe_zip_hash    = local.xacct_inputs.probe_zip_hash
  probe_role_arn    = local.xacct_inputs.probe_role_arn
  assume_role_arn   = local.xacct_inputs.assume_role_arn
}

module "x_us_west_2" {
  source            = "./modules/probe"
  providers         = { aws = aws.x_us_west_2 }
  target_account_id = local.xacct_inputs.target_account_id
  results_bucket    = local.xacct_inputs.results_bucket
  probe_zip         = local.xacct_inputs.probe_zip
  probe_zip_hash    = local.xacct_inputs.probe_zip_hash
  probe_role_arn    = local.xacct_inputs.probe_role_arn
  assume_role_arn   = local.xacct_inputs.assume_role_arn
}

module "x_eu_west_2" {
  source            = "./modules/probe"
  providers         = { aws = aws.x_eu_west_2 }
  target_account_id = local.xacct_inputs.target_account_id
  results_bucket    = local.xacct_inputs.results_bucket
  probe_zip         = local.xacct_inputs.probe_zip
  probe_zip_hash    = local.xacct_inputs.probe_zip_hash
  probe_role_arn    = local.xacct_inputs.probe_role_arn
  assume_role_arn   = local.xacct_inputs.assume_role_arn
}

module "x_ap_southeast_1" {
  source            = "./modules/probe"
  providers         = { aws = aws.x_ap_southeast_1 }
  target_account_id = local.xacct_inputs.target_account_id
  results_bucket    = local.xacct_inputs.results_bucket
  probe_zip         = local.xacct_inputs.probe_zip
  probe_zip_hash    = local.xacct_inputs.probe_zip_hash
  probe_role_arn    = local.xacct_inputs.probe_role_arn
  assume_role_arn   = local.xacct_inputs.assume_role_arn
}

module "x_sa_east_1" {
  source            = "./modules/probe"
  providers         = { aws = aws.x_sa_east_1 }
  target_account_id = local.xacct_inputs.target_account_id
  results_bucket    = local.xacct_inputs.results_bucket
  probe_zip         = local.xacct_inputs.probe_zip
  probe_zip_hash    = local.xacct_inputs.probe_zip_hash
  probe_role_arn    = local.xacct_inputs.probe_role_arn
  assume_role_arn   = local.xacct_inputs.assume_role_arn
}
