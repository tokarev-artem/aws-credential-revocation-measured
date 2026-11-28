terraform {
  required_version = ">= 1.6"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

# Runs in the management account (Organizations, Identity Center, Budgets live there).
provider "aws" {
  profile = var.mgmt_profile
  region  = "eu-central-1"

  default_tags {
    tags = {
      Project   = "iam-revocation-research"
      ManagedBy = "terraform"
    }
  }
}
