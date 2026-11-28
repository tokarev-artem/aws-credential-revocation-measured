variable "mgmt_profile" {
  description = "AWS CLI profile for the Organizations management account."
  type        = string
  default     = "management"
}

variable "sso_session_name" {
  description = "sso-session name in ~/.aws/config, used in the aws_config_profiles output."
  type        = string
  default     = "my-sso"
}

variable "target_account_email" {
  description = "Root email for the revocation-target account (must be unique across AWS)."
  type        = string
}

variable "xacct_account_email" {
  description = "Root email for the revocation-xacct account (must be unique across AWS)."
  type        = string
}

variable "budget_notification_email" {
  description = "Where budget alerts are sent."
  type        = string
}

variable "budget_limit_usd" {
  type    = number
  default = 100
}

variable "allowed_regions" {
  description = "Regions the research accounts may use."
  type        = list(string)
  default = [
    "us-east-1",
    "us-west-2",
    "eu-central-1",
    "eu-west-2",
    "ap-southeast-1",
    "sa-east-1",
  ]
}

variable "identity_center_instance_arn" {
  type    = string
}

variable "admin_permission_set_arn" {
  description = "Existing AWSAdministratorAccess permission set."
  type        = string
}

variable "admin_user_id" {
  description = "Identity Center user that gets admin access to the research accounts."
  type        = string
}
