variable "prefix" {
  description = "Name prefix for every resource in this module."
  type        = string
}

variable "image_uri" {
  description = "Image for both functions, pinned by digest (<repo>@sha256:...). null is allowed only for the targeted ECR bootstrap apply; the functions refuse to plan without it."
  type        = string
  default     = null
}

variable "reserved_concurrency" {
  description = "Reserved concurrent executions applied to both the gate and the runner."
  type        = number
}

variable "log_groups" {
  description = "Log group name and ARN per function (gate, runner), owned by the data module."
  type        = map(object({ name = string, arn = string }))
}

variable "tokens_table_name" {
  description = "DynamoDB tokens table name (gate env GATE_TABLE)."
  type        = string
}

variable "tokens_table_arn" {
  description = "DynamoDB tokens table ARN (gate read access and the guardrails deny)."
  type        = string
}

variable "ceiling_policy_statements" {
  description = <<-EOT
    IAM policy statements for the <prefix>-ceiling policy on the exec role: the
    upper bound of every token (plus IAM under token_iam_prefix, when set),
    which each token's session policy narrows.
    The default is exactly ec2:StartInstances, ec2:StopInstances and
    ec2:RebootInstances on instance/*, plus ec2:DescribeInstances on *.
    The ceiling is the security boundary. It must not grant any action that
    runs code as another principal or returns or creates credentials (e.g.
    ssm:SendCommand, ssm:StartSession, ec2-instance-connect:SendSSHPublicKey,
    ec2:ModifyInstanceAttribute, lambda:UpdateFunctionCode,
    ecs:ExecuteCommand, ecr:GetAuthorizationToken,
    codeartifact:GetAuthorizationToken, redshift:GetClusterCredentials, RDS
    IAM auth) beyond what token holders may keep indefinitely: such access
    escapes the session and survives revocation, even for proxy-only tokens.
  EOT
  type        = any
  nullable    = false
  default = [
    {
      Sid      = "InstancePower"
      Effect   = "Allow"
      Action   = ["ec2:StartInstances", "ec2:StopInstances", "ec2:RebootInstances"]
      Resource = "arn:aws:ec2:*:*:instance/*"
    },
    {
      Sid      = "DescribeInstances"
      Effect   = "Allow"
      Action   = "ec2:DescribeInstances"
      Resource = "*"
    },
  ]

  validation {
    condition     = length(var.ceiling_policy_statements) > 0 || length(var.ceiling_policy_arns) > 0
    error_message = "Set ceiling_policy_statements, ceiling_policy_arns, or both: the ceiling can't be empty."
  }
}

variable "ceiling_policy_arns" {
  description = <<-EOT
    Existing managed policies attached to the exec role as part of the ceiling, alongside
    ceiling_policy_statements (set that to [] to use only these). For example
    ["arn:aws:iam::aws:policy/PowerUserAccess"]. The guardrails still apply on top, and the
    same rule holds: whatever these grant that runs code as another principal or yields
    credentials survives revocation.
  EOT
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    condition     = alltrue([for arn in var.ceiling_policy_arns : can(regex("^arn:aws[a-z-]*:iam::(aws|[0-9]{12}):policy/", arn))])
    error_message = "ceiling_policy_arns must be IAM managed policy ARNs."
  }
}

variable "token_iam_prefix" {
  description = "Name prefix of the roles, instance profiles and managed policies tokens may manage, under the boundary policy. null denies all IAM except creating service-linked roles. Validated in the root module."
  type        = string
  default     = null
}
