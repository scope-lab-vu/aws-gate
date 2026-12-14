variable "region" {
  description = "AWS region for all resources."
  type        = string
  default     = "us-east-1"
}

variable "prefix" {
  description = "Name prefix for every resource (<prefix>-tokens, <prefix>-gate, <prefix>-exec-<ceiling>, ...). Must match the bootstrap stack and the admin CLI's --prefix."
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

variable "ceilings" {
  description = "Ceilings by name, e.g. { default = { policy_arns = [\"arn:aws:iam::aws:policy/PowerUserAccess\"] }, teamx = { policy_arns = [...], iam = true } }. Each is its own exec role and the upper bound of the tokens issued for it. null uses the gate module default: one ceiling, \"default\", that only starts, stops, reboots and describes EC2 instances. See the gate module variable for its shape and for what must never be granted, and docs/admin.md."
  type = map(object({
    policy_arns = optional(list(string), [])
    policy_json = optional(string)
    iam         = optional(bool, false)
  }))
  default = null

  validation {
    condition     = var.ceilings == null ? true : length(var.ceilings) > 0
    error_message = "Define at least one ceiling."
  }

  # Part of role names (<prefix>-exec-<name>) and paths; no / so paths can't nest.
  validation {
    condition     = var.ceilings == null ? true : alltrue([for name in keys(var.ceilings) : can(regex("^[a-z0-9][a-z0-9-]{0,23}$", name))])
    error_message = "Ceiling names must be 1-24 lowercase letters, digits and hyphens, starting with a letter or digit."
  }

  validation {
    condition     = var.ceilings == null ? true : alltrue([for c in values(var.ceilings) : length(c.policy_arns) > 0 || c.policy_json != null])
    error_message = "Every ceiling needs policy_arns, policy_json or both."
  }

  validation {
    condition     = var.ceilings == null ? true : alltrue([for c in values(var.ceilings) : c.policy_json == null || can(jsondecode(c.policy_json).Statement)])
    error_message = "policy_json must be a policy document (JSON with a Statement)."
  }

  # A ceiling policy under an IAM path would let that ceiling's tokens rewrite it.
  validation {
    condition = var.ceilings == null ? true : alltrue(flatten([
      for c in values(var.ceilings) : [
        for arn in c.policy_arns : can(regex("^arn:aws:iam::(aws|[0-9]{12}):policy/", arn)) && !strcontains(arn, ":policy/${var.prefix}/")
      ]
    ]))
    error_message = "policy_arns must be IAM managed policy ARNs, none under the path /<prefix>/."
  }
}
