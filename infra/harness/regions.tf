locals {
  region_inputs = {
    account_id      = local.account_id
    results_bucket  = aws_s3_bucket.results.bucket
    probe_zip       = data.archive_file.probe.output_path
    probe_zip_hash  = data.archive_file.probe.output_base64sha256
    target_zip      = data.archive_file.target.output_path
    target_zip_hash = data.archive_file.target.output_base64sha256
    probe_role_arn  = aws_iam_role.probe_exec.arn
    target_role_arn = aws_iam_role.target_exec.arn
    assume_role_arn = aws_iam_role.assume_target.arn
  }
}

# Terraform can't for_each over providers, hence one block per region.

module "us_east_1" {
  source          = "./modules/region"
  providers       = { aws = aws.us_east_1 }
  account_id      = local.region_inputs.account_id
  results_bucket  = local.region_inputs.results_bucket
  probe_zip       = local.region_inputs.probe_zip
  probe_zip_hash  = local.region_inputs.probe_zip_hash
  target_zip      = local.region_inputs.target_zip
  target_zip_hash = local.region_inputs.target_zip_hash
  probe_role_arn  = local.region_inputs.probe_role_arn
  target_role_arn = local.region_inputs.target_role_arn
  assume_role_arn = local.region_inputs.assume_role_arn
}

module "us_west_2" {
  source          = "./modules/region"
  providers       = { aws = aws.us_west_2 }
  account_id      = local.region_inputs.account_id
  results_bucket  = local.region_inputs.results_bucket
  probe_zip       = local.region_inputs.probe_zip
  probe_zip_hash  = local.region_inputs.probe_zip_hash
  target_zip      = local.region_inputs.target_zip
  target_zip_hash = local.region_inputs.target_zip_hash
  probe_role_arn  = local.region_inputs.probe_role_arn
  target_role_arn = local.region_inputs.target_role_arn
  assume_role_arn = local.region_inputs.assume_role_arn
}

module "eu_central_1" {
  source          = "./modules/region"
  providers       = { aws = aws }
  account_id      = local.region_inputs.account_id
  results_bucket  = local.region_inputs.results_bucket
  probe_zip       = local.region_inputs.probe_zip
  probe_zip_hash  = local.region_inputs.probe_zip_hash
  target_zip      = local.region_inputs.target_zip
  target_zip_hash = local.region_inputs.target_zip_hash
  probe_role_arn  = local.region_inputs.probe_role_arn
  target_role_arn = local.region_inputs.target_role_arn
  assume_role_arn = local.region_inputs.assume_role_arn
}

module "eu_west_2" {
  source          = "./modules/region"
  providers       = { aws = aws.eu_west_2 }
  account_id      = local.region_inputs.account_id
  results_bucket  = local.region_inputs.results_bucket
  probe_zip       = local.region_inputs.probe_zip
  probe_zip_hash  = local.region_inputs.probe_zip_hash
  target_zip      = local.region_inputs.target_zip
  target_zip_hash = local.region_inputs.target_zip_hash
  probe_role_arn  = local.region_inputs.probe_role_arn
  target_role_arn = local.region_inputs.target_role_arn
  assume_role_arn = local.region_inputs.assume_role_arn
}

module "ap_southeast_1" {
  source          = "./modules/region"
  providers       = { aws = aws.ap_southeast_1 }
  account_id      = local.region_inputs.account_id
  results_bucket  = local.region_inputs.results_bucket
  probe_zip       = local.region_inputs.probe_zip
  probe_zip_hash  = local.region_inputs.probe_zip_hash
  target_zip      = local.region_inputs.target_zip
  target_zip_hash = local.region_inputs.target_zip_hash
  probe_role_arn  = local.region_inputs.probe_role_arn
  target_role_arn = local.region_inputs.target_role_arn
  assume_role_arn = local.region_inputs.assume_role_arn
}

module "sa_east_1" {
  source          = "./modules/region"
  providers       = { aws = aws.sa_east_1 }
  account_id      = local.region_inputs.account_id
  results_bucket  = local.region_inputs.results_bucket
  probe_zip       = local.region_inputs.probe_zip
  probe_zip_hash  = local.region_inputs.probe_zip_hash
  target_zip      = local.region_inputs.target_zip
  target_zip_hash = local.region_inputs.target_zip_hash
  probe_role_arn  = local.region_inputs.probe_role_arn
  target_role_arn = local.region_inputs.target_role_arn
  assume_role_arn = local.region_inputs.assume_role_arn
}

locals {
  regions = {
    for m in [
      module.us_east_1, module.us_west_2, module.eu_central_1,
      module.eu_west_2, module.ap_southeast_1, module.sa_east_1,
    ] : m.region => m.targets
  }
}

# Consumed by the orchestrator (harness/revocation). Gitignored.
resource "local_file" "targets" {
  filename = "${path.root}/../../harness/targets.json"
  content = jsonencode({
    account_id       = local.account_id
    results_bucket   = aws_s3_bucket.results.bucket
    probe_policy_arn = aws_iam_policy.probe_access.arn
    assume_role_arn  = aws_iam_role.assume_target.arn
    regions          = local.regions
    # Where probe Lambdas run. Target keeps 2 of its 5 concurrency for
    # rev-probe-target, so the Lambda probe isn't throttled by our own probes.
    probe_pools = [
      { name = "target", profile = var.profile, function = "rev-probe", slots = 3 },
      { name = "xacct", profile = var.xacct_profile, function = "rev-probe", slots = 5 },
    ]
  })

  depends_on = [
    module.x_eu_central_1, module.x_us_east_1, module.x_us_west_2,
    module.x_eu_west_2, module.x_ap_southeast_1, module.x_sa_east_1,
  ]
}

output "regions" {
  value = keys(local.regions)
}
