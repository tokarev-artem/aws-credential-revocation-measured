terraform {
  required_version = ">= 1.6"

  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 6.0" }
    archive = { source = "hashicorp/archive", version = "~> 2.6" }
    local   = { source = "hashicorp/local", version = "~> 2.5" }
  }
}

locals {
  default_tags = { tags = { Project = "iam-revocation-research", ManagedBy = "terraform" } }
}

# Everything lives in the revocation-target account.
provider "aws" {
  profile = var.profile
  region  = "eu-central-1"
  default_tags { tags = local.default_tags.tags }
}

provider "aws" {
  alias   = "us_east_1"
  profile = var.profile
  region  = "us-east-1"
  default_tags { tags = local.default_tags.tags }
}

provider "aws" {
  alias   = "us_west_2"
  profile = var.profile
  region  = "us-west-2"
  default_tags { tags = local.default_tags.tags }
}

provider "aws" {
  alias   = "eu_west_2"
  profile = var.profile
  region  = "eu-west-2"
  default_tags { tags = local.default_tags.tags }
}

provider "aws" {
  alias   = "ap_southeast_1"
  profile = var.profile
  region  = "ap-southeast-1"
  default_tags { tags = local.default_tags.tags }
}

provider "aws" {
  alias   = "sa_east_1"
  profile = var.profile
  region  = "sa-east-1"
  default_tags { tags = local.default_tags.tags }
}

variable "profile" {
  type    = string
  default = "revocation-target"
}
