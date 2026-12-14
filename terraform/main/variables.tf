variable "region" {
  description = "AWS region for all resources."
  type        = string
  default     = "us-east-1"
}

variable "prefix" {
  description = "Name prefix for every resource (<prefix>-tokens, <prefix>-gate, <prefix>-exec, ...). Must match the bootstrap stack and the admin CLI's --prefix."
  type        = string
  default     = "aws-gate"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{0,30}[a-z0-9]$", var.prefix))
    error_message = "prefix must be 2-32 characters of lowercase letters, digits and hyphens, starting with a letter and not ending with a hyphen."
  }
}

variable "image_uri" {
  description = "Lambda image pinned by digest (<ecr repo url>@sha256:<digest>), passed by `make tf-plan` / `make tf-apply`. Leave unset only for the targeted ECR bootstrap apply."
  type        = string
  default     = null

  validation {
    condition     = var.image_uri == null || can(regex("^[^@:]+(:[0-9]+)?/[^@]+@sha256:[0-9a-f]{64}$", var.image_uri))
    error_message = "image_uri must be pinned by digest: <repository url>@sha256:<64 hex digits>."
  }
}

variable "reserved_concurrency" {
  description = "Reserved concurrent executions applied to both the gate and the runner, so every gate slot can get a runner. Requires at least 100 unreserved concurrency left in the account after reserving 2x this value."
  type        = number
  default     = 5

  validation {
    condition     = var.reserved_concurrency >= 1
    error_message = "reserved_concurrency must be at least 1; 0 throttles every request."
  }
}

variable "log_retention_days" {
  description = "CloudWatch log retention in days for both functions."
  type        = number
  default     = 90
}

variable "ceiling_policy_statements" {
  description = "IAM policy statements for the <prefix>-ceiling policy on the exec role (the upper bound of every token, plus IAM under token_iam_prefix when set). null uses the gate module default: ec2:StartInstances, ec2:StopInstances and ec2:RebootInstances on instance/*, plus ec2:DescribeInstances on *. See the gate module variable for what must never be granted here."
  type        = any
  default     = null
}

variable "ceiling_policy_arns" {
  description = "Existing managed policies added to the ceiling, e.g. [\"arn:aws:iam::aws:policy/PowerUserAccess\"]. Set ceiling_policy_statements = [] to use only these. The guardrails still apply."
  type        = list(string)
  default     = []
}

variable "token_iam_prefix" {
  description = "Lets tokens manage IAM roles, instance profiles and managed policies whose names start with this prefix (e.g. \"gated-\"), each role capped by the <prefix>-boundary policy. null denies all IAM except creating service-linked roles. See docs/admin.md, \"Letting tokens manage IAM roles\": a token allowed to create and pass these roles can act with the full ceiling."
  type        = string
  default     = null

  validation {
    condition     = var.token_iam_prefix == null || can(regex("^[A-Za-z0-9+=,.@_-]{2,32}$", var.token_iam_prefix))
    error_message = "token_iam_prefix must be 2-32 IAM name characters (letters, digits, +=,.@_-), without / or wildcards."
  }

  # IAM's * matches across /, so a prefix that is a prefix of an AWS path (aws-service-role/,
  # aws-reserved/, service-role/) or of the gate's own names would reach those roles.
  validation {
    condition = var.token_iam_prefix == null || alltrue([
      for reserved in ["aws", "service-role", "${var.prefix}-"] :
      !startswith(lower(var.token_iam_prefix), lower(reserved)) && !startswith(lower(reserved), lower(var.token_iam_prefix))
    ])
    error_message = "token_iam_prefix must not overlap \"aws\", \"service-role\" or the gate's own \"<prefix>-\" names (case-insensitive)."
  }

  # A ceiling policy under the prefix would let tokens rewrite their own ceiling.
  validation {
    condition = var.token_iam_prefix == null || alltrue([
      for arn in var.ceiling_policy_arns :
      !startswith(lower(try(split(":policy/", arn)[1], "")), lower(var.token_iam_prefix)) if !startswith(arn, "arn:aws:iam::aws:")
    ])
    error_message = "No ceiling_policy_arns entry may be named or pathed under token_iam_prefix: tokens could rewrite it."
  }
}
