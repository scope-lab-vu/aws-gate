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

variable "ceilings" {
  description = <<-EOT
    Ceilings by name. Each is its own exec role, <prefix>-exec-<name>, the upper bound of
    the tokens issued for it, which each token's session policy narrows. A ceiling is
    policy_arns (existing managed policies), policy_json (a policy document) or both.
    With iam = true, tokens manage roles, instance profiles and managed policies under the
    path /<prefix>/<name>/, and every such role carries the ceiling's policy as its
    permissions boundary; the copied ceiling must then fit in 6,144 characters.
    The default is one ceiling, "default": exactly ec2:StartInstances, ec2:StopInstances and
    ec2:RebootInstances on instance/*, plus ec2:DescribeInstances on *.
    A ceiling is the security boundary. It must not grant any action that runs code as
    another principal or returns or creates credentials (e.g. ssm:SendCommand,
    ssm:StartSession, ec2-instance-connect:SendSSHPublicKey, ec2:ModifyInstanceAttribute,
    lambda:UpdateFunctionCode, ecs:ExecuteCommand, ecr:GetAuthorizationToken,
    codeartifact:GetAuthorizationToken, redshift:GetClusterCredentials, RDS IAM auth) beyond
    what its token holders may keep indefinitely: such access escapes the session and
    survives revocation, even for proxy-only tokens. Validated in the root module.
  EOT
  type = map(object({
    policy_arns = optional(list(string), [])
    policy_json = optional(string)
    iam         = optional(bool, false)
  }))
  nullable = false
  default = {
    default = {
      policy_json = <<-EOT
        {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Sid": "InstancePower",
              "Effect": "Allow",
              "Action": ["ec2:StartInstances", "ec2:StopInstances", "ec2:RebootInstances"],
              "Resource": "arn:aws:ec2:*:*:instance/*"
            },
            {
              "Sid": "DescribeInstances",
              "Effect": "Allow",
              "Action": "ec2:DescribeInstances",
              "Resource": "*"
            }
          ]
        }
      EOT
    }
  }
}
