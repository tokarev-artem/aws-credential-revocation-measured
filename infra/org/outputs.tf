output "research_ou_id" {
  value = aws_organizations_organizational_unit.research.id
}

output "account_ids" {
  value = { for k, a in aws_organizations_account.research : k => a.id }
}

output "aws_config_profiles" {
  description = "Paste into ~/.aws/config"
  value = join("\n\n", [
    for k, a in aws_organizations_account.research : <<-EOT
      [profile revocation-${k}]
      sso_session = ${var.sso_session_name}
      sso_account_id = ${a.id}
      sso_role_name = AWSAdministratorAccess
      region = eu-central-1
    EOT
  ])
}
