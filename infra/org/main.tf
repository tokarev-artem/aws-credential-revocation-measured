data "aws_organizations_organization" "this" {}

locals {
  root_id = data.aws_organizations_organization.this.roots[0].id

  accounts = {
    target = var.target_account_email
    xacct  = var.xacct_account_email
  }
}

# ---------------------------------------------------------------------------
# Research OU — deliberately NOT registered with Control Tower, so the landing
# zone's BaselineGuardrails (no IAM users/keys, Frankfurt-only) don't apply.
# ---------------------------------------------------------------------------
resource "aws_organizations_organizational_unit" "research" {
  name      = "Research"
  parent_id = local.root_id
}

resource "aws_organizations_policy" "research_guardrails" {
  name        = "ResearchGuardrails"
  description = "Minimal guardrails for the IAM revocation research accounts."
  type        = "SERVICE_CONTROL_POLICY"

  content = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "DenyLeavingOrganization"
        Effect   = "Deny"
        Action   = "organizations:LeaveOrganization"
        Resource = "*"
      },
      {
        Sid      = "DenyRootUser"
        Effect   = "Deny"
        Action   = "*"
        Resource = "*"
        Condition = {
          ArnLike = { "aws:PrincipalArn" = "arn:aws:iam::*:root" }
        }
      },
      {
        Sid    = "DenyOutsideResearchRegions"
        Effect = "Deny"
        NotAction = [
          "account:*",
          "aws-portal:*",
          "billing:*",
          "budgets:*",
          "ce:*",
          "cloudfront:*",
          "health:*",
          "iam:*",
          "kms:*",
          "organizations:*",
          "pricing:*",
          "route53:*",
          "s3:GetAccountPublic*",
          "s3:ListAllMyBuckets",
          "s3:PutAccountPublic*",
          "servicequotas:*",
          "sso:*",
          "sso-directory:*",
          "sts:*",
          "support:*",
          "trustedadvisor:*",
        ]
        Resource = "*"
        Condition = {
          StringNotEquals = { "aws:RequestedRegion" = var.allowed_regions }
        }
      },
    ]
  })
}

resource "aws_organizations_policy_attachment" "research_guardrails" {
  policy_id = aws_organizations_policy.research_guardrails.id
  target_id = aws_organizations_organizational_unit.research.id
}

# ---------------------------------------------------------------------------
# Accounts
# ---------------------------------------------------------------------------
resource "aws_organizations_account" "research" {
  for_each = local.accounts

  name              = "revocation-${each.key}"
  email             = each.value
  parent_id         = aws_organizations_organizational_unit.research.id
  role_name         = "OrganizationAccountAccessRole"
  close_on_deletion = true

  # Make sure guardrails are in place before the account exists.
  depends_on = [aws_organizations_policy_attachment.research_guardrails]

  lifecycle {
    ignore_changes = [role_name]
  }
}

# ---------------------------------------------------------------------------
# Identity Center access (existing AWSAdministratorAccess permission set)
# ---------------------------------------------------------------------------
resource "aws_ssoadmin_account_assignment" "admin" {
  for_each = aws_organizations_account.research

  instance_arn       = var.identity_center_instance_arn
  permission_set_arn = var.admin_permission_set_arn
  principal_type     = "USER"
  principal_id       = var.admin_user_id
  target_type        = "AWS_ACCOUNT"
  target_id          = each.value.id
}

# ---------------------------------------------------------------------------
# Budget scoped to the research accounts
# ---------------------------------------------------------------------------
resource "aws_budgets_budget" "research" {
  name         = "iam-revocation-research"
  budget_type  = "COST"
  limit_amount = tostring(var.budget_limit_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  cost_filter {
    name   = "LinkedAccount"
    values = [for a in aws_organizations_account.research : a.id]
  }

  dynamic "notification" {
    for_each = [25, 50, 80, 100]
    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value
      threshold_type             = "PERCENTAGE"
      notification_type          = "ACTUAL"
      subscriber_email_addresses = [var.budget_notification_email]
    }
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.budget_notification_email]
  }
}
