# Copy to terraform.tfvars and fill in. terraform.tfvars is gitignored.
mgmt_profile              = "my-management-profile"
sso_session_name          = "my-sso"
target_account_email      = "you+revocation-target@example.com"
xacct_account_email       = "you+revocation-xacct@example.com"
budget_notification_email = "you@example.com"
budget_limit_usd          = 100

# IAM Identity Center: who gets admin access to the two research accounts.
identity_center_instance_arn = "arn:aws:sso:::instance/ssoins-xxxxxxxxxxxxxxxx"
admin_permission_set_arn     = "arn:aws:sso:::permissionSet/ssoins-xxxxxxxxxxxxxxxx/ps-xxxxxxxxxxxxxxxx"
admin_user_id                = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
