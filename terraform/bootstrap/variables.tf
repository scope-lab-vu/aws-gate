variable "region" {
  description = "AWS region in which to create the state bucket."
  type        = string
  default     = "us-east-1"
}

variable "prefix" {
  description = "Name prefix shared with terraform/main and the admin CLI. The state bucket is <prefix>-tfstate-<account_id>."
  type        = string
  default     = "aws-gate"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{0,30}[a-z0-9]$", var.prefix))
    error_message = "prefix must be 2-32 characters of lowercase letters, digits and hyphens, starting with a letter and not ending with a hyphen."
  }
}
