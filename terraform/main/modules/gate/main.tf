data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

# The bootstrap stack's state bucket, looked up by its derived name so the
# guardrails deny names the real ARN (apply fails if it doesn't exist).
data "aws_s3_bucket" "state" {
  bucket = "${var.prefix}-tfstate-${data.aws_caller_identity.current.account_id}"
}

locals {
  # One image serves both functions; image_config.command selects the handler.
  # Each layer outlives the one below: runner 25 s < gate's invoke read
  # timeout 35 s (in code) < gate 45 s < client HTTP 60 s.
  functions = {
    gate = {
      handler = "aws_gate_lambda.app.handler"
      timeout = 45
      memory  = 256
    }
    runner = {
      handler = "aws_gate_lambda.runner.handler"
      timeout = 25
      memory  = 1024
    }
  }
}

# ---------------------------------------------------------------------------
# ECR repository. Tags are content hashes and immutable; functions deploy by
# digest. Created first with a targeted apply (make tf-bootstrap-ecr).
# ---------------------------------------------------------------------------
resource "aws_ecr_repository" "this" {
  name                 = var.prefix
  image_tag_mutability = "IMMUTABLE"
  # Lets `terraform destroy -target=module.gate` (the compromise response) remove
  # the repo with its images; `make image` rebuilds from git.
  force_delete = true

  image_scanning_configuration {
    scan_on_push = true
  }
}

# Keeps the 3 newest images: the deployed one plus two rollbacks. `make image` pushes
# right before `make tf-apply`, so the deployed image is always among the newest.
# Builds use --provenance=false, so there are no untagged child manifests for the
# rule to expire from under a tagged image.
resource "aws_ecr_lifecycle_policy" "this" {
  repository = aws_ecr_repository.this.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Keep the 3 newest images"
      selection = {
        tagStatus   = "any"
        countType   = "imageCountMoreThan"
        countNumber = 3
      }
      action = { type = "expire" }
    }]
  })
}

# ---------------------------------------------------------------------------
# Function roles. The gate reads tokens, assumes the exec roles and invokes the runner.
# The runner runs untrusted argv, so it can only write its own log group.
# Each role logs only to its own group, so neither can forge the other's.
# ---------------------------------------------------------------------------
resource "aws_iam_role" "function" {
  for_each = local.functions

  name = "${var.prefix}-${each.key}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

locals {
  function_statements = {
    gate = [
      {
        Sid      = "ReadTokens"
        Effect   = "Allow"
        Action   = "dynamodb:GetItem"
        Resource = var.tokens_table_arn
      },
      {
        Sid      = "AssumeExec"
        Effect   = "Allow"
        Action   = ["sts:AssumeRole", "sts:SetSourceIdentity"]
        Resource = [for role in values(aws_iam_role.exec) : role.arn]
      },
      {
        Sid      = "InvokeRunner"
        Effect   = "Allow"
        Action   = "lambda:InvokeFunction"
        Resource = aws_lambda_function.this["runner"].arn
      },
    ]
    runner = []
  }
}

resource "aws_iam_role_policy" "function" {
  for_each = local.functions

  name = "${var.prefix}-${each.key}"
  role = aws_iam_role.function[each.key].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [{
        Sid      = "OwnLogGroup"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${var.log_groups[each.key].arn}:*"
      }],
      local.function_statements[each.key],
    )
  })
}

# ---------------------------------------------------------------------------
# Functions. The runner gets no environment here: runner.py sets its own
# lockdown variables before importing awscli. It has no URL and no resource
# policy; only the gate role's identity policy can invoke it.
# ---------------------------------------------------------------------------
resource "aws_lambda_function" "this" {
  for_each = local.functions

  function_name                  = "${var.prefix}-${each.key}"
  role                           = aws_iam_role.function[each.key].arn
  package_type                   = "Image"
  image_uri                      = var.image_uri
  architectures                  = ["x86_64"]
  timeout                        = each.value.timeout
  memory_size                    = each.value.memory
  reserved_concurrent_executions = var.reserved_concurrency

  image_config {
    command = [each.value.handler]
  }

  logging_config {
    log_format = "Text"
    log_group  = var.log_groups[each.key].name
  }

  dynamic "environment" {
    for_each = each.key == "gate" ? [1] : []
    content {
      variables = {
        GATE_TABLE            = var.tokens_table_name
        GATE_EXEC_ROLE_PREFIX = "arn:aws:iam::${local.account}:role/${var.prefix}-exec-"
        GATE_RUNNER_FUNCTION  = "${var.prefix}-runner"
      }
    }
  }

  lifecycle {
    precondition {
      condition     = var.image_uri != null
      error_message = "image_uri is required (<repo>@sha256:...). Only the targeted ECR bootstrap apply may omit it."
    }
  }
}

# Auth NONE: the bearer token is the auth. Since provider 6.28.0 this resource
# adds both resource-policy statements itself (public lambda:InvokeFunctionUrl,
# and lambda:InvokeFunction conditioned on lambda:InvokedViaFunctionUrl), so
# there is deliberately no Lambda permission resource: it would duplicate a
# statement or clash on its id.
resource "aws_lambda_function_url" "gate" {
  function_name      = aws_lambda_function.this["gate"].function_name
  authorization_type = "NONE"
}

# ---------------------------------------------------------------------------
# Exec roles, one per ceiling. Every token session assumes its ceiling's role
# with the token's policy as an STS session policy. The trust policy admits
# only the gate role, and only with RoleSessionName and SourceIdentity both
# set to a token id, so a code path that forgets either fails instead of
# minting an unrevocable session. Both actions are required to pass
# SourceIdentity.
#
# The admin CLI owns one inline deny policy on each exec role (the token
# revocation list). Terraform must never own it: policies are attached here
# only with the non-exclusive attachment resource below, never through role
# arguments or the exclusive-set resources, which would delete that policy on
# the next apply and silently un-revoke every token. force_detach_policies
# lets terraform destroy (the compromise response) remove the unmanaged
# inline policy instead of failing with DeleteConflict.
#
# Exec roles stay at path /, untagged and without a boundary, outside
# everything a token may manage.
# ---------------------------------------------------------------------------
resource "aws_iam_role" "exec" {
  for_each = var.ceilings

  name                  = "${var.prefix}-exec-${each.key}"
  max_session_duration  = 3600
  force_detach_policies = true

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    # One statement per action: sts:RoleSessionName is not in the request context when
    # sts:SetSourceIdentity is evaluated, so a shared condition on it denies every call.
    # The AssumeRole statement also requires sts:SourceIdentity, so a session without one
    # is refused (StringLike fails on a missing key).
    Statement = [
      {
        Sid       = "GateTokenSessions"
        Effect    = "Allow"
        Principal = { AWS = aws_iam_role.function["gate"].arn }
        Action    = "sts:AssumeRole"
        Condition = {
          StringLike = {
            "sts:RoleSessionName" = "gk_*"
            "sts:SourceIdentity"  = "gk_*"
          }
        }
      },
      {
        Sid       = "GateTokenSourceIdentity"
        Effect    = "Allow"
        Principal = { AWS = aws_iam_role.function["gate"].arn }
        Action    = "sts:SetSourceIdentity"
        Condition = {
          StringLike = { "sts:SourceIdentity" = "gk_*" }
        }
      },
    ]
  })
}

# ---------------------------------------------------------------------------
# Guardrails: the backstop. Explicit denies on control-plane services and on
# the gate's own resources. Table write would un-revoke a token; ECR push or
# function code updates would run code as the gate role, which can assume
# every exec role. Function and repository ARNs are built from names, so a
# ceiling policy (which holds these statements, and which IAM won't delete
# while roles use it as their boundary) doesn't block the rest of a destroy.
# ---------------------------------------------------------------------------
locals {
  account = data.aws_caller_identity.current.account_id
  region  = data.aws_region.current.region
  # Only CreateServiceLinkedRole carries iam:AWSServiceName, so this exempts exactly it. Never
  # exempt IAM actions with NotAction instead: in a Deny it matches every other service too.
  not_service_linked_role = { Null = { "iam:AWSServiceName" = "true" } }

  guardrail_statements = [
    {
      Sid    = "DenyControlPlane"
      Effect = "Deny"
      Action = [
        "sts:*",
        "organizations:*",
        "account:*",
        "cloudtrail:*",
        "config:*",
        "guardduty:*",
        "securityhub:*",
        # Identity Center: users, groups and permission set assignments.
        "sso:*",
        "sso-directory:*",
        "identitystore:*",
        # Sharing resources out of the account.
        "ram:*",
      ]
      Resource = "*"
    },
    {
      # Recovery: no destroying keys (data encrypted under them becomes unreadable).
      Sid    = "DenyDestroyingKeys"
      Effect = "Deny"
      Action = [
        "kms:ScheduleKeyDeletion",
        "kms:DisableKey",
      ]
      Resource = "*"
    },
    {
      Sid    = "DenyGateResources"
      Effect = "Deny"
      Action = "*"
      Resource = concat(
        [
          var.tokens_table_arn,
          "${var.tokens_table_arn}/*",
          "arn:aws:ecr:${local.region}:${local.account}:repository/${var.prefix}",
          data.aws_s3_bucket.state.arn,
          "${data.aws_s3_bucket.state.arn}/*",
        ],
        flatten([
          for fn in keys(local.functions) : [
            "arn:aws:lambda:${local.region}:${local.account}:function:${var.prefix}-${fn}",
            "arn:aws:lambda:${local.region}:${local.account}:function:${var.prefix}-${fn}:*",
          ]
        ]),
        flatten([
          for lg in values(var.log_groups) : [lg.arn, "${lg.arn}:*"]
        ]),
      )
    },
  ]
}

# Ceilings without IAM: no IAM except creating service-linked roles.
resource "aws_iam_policy" "guardrails" {
  name        = "${var.prefix}-guardrails"
  description = "Explicit denies for aws-gate token sessions: IAM and other control-plane services, and the gate's own resources."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(local.guardrail_statements, [{
      Sid       = "DenyIam"
      Effect    = "Deny"
      Action    = "iam:*"
      Resource  = "*"
      Condition = local.not_service_linked_role
    }])
  })
}

# ---------------------------------------------------------------------------
# IAM ceilings. Tokens manage the roles, instance profiles and policies under
# the path /<prefix>/<ceiling>/: the path is part of the ARN, set at creation
# and immutable, so it can't be forged or changed. The ceiling policy is both
# the exec role's only policy and the permissions boundary every role under
# the path must carry, so a role a token makes, and any role that role makes,
# can do no more than the token's ceiling. It copies the documents of
# policy_arns at apply time; exec and its roles share the copy.
# ---------------------------------------------------------------------------
locals {
  iam_ceilings       = { for name, c in var.ceilings : name => c if c.iam }
  aws_managed        = "arn:aws:iam::aws:policy/*"
  iam_paths          = { for name in keys(local.iam_ceilings) : name => "/${var.prefix}/${name}/" }
  ceiling_policy_arn = { for name in keys(local.iam_ceilings) : name => "arn:aws:iam::${local.account}:policy/${var.prefix}-ceiling-${name}" }
  # role/..., instance-profile/..., policy/... under the ceiling's path.
  own_iam = {
    for name, path in local.iam_paths : name => [
      for type in ["role", "instance-profile", "policy"] : "arn:aws:iam::${local.account}:${type}${path}*"
    ]
  }

  iam_statements = {
    for name, own in local.own_iam : name => [
      {
        Sid      = "OwnIam"
        Effect   = "Allow"
        Action   = "iam:*"
        Resource = own
      },
      {
        # Terraform's aws_iam_policy data source reads AWS managed policies.
        Sid      = "ReadAwsManagedPolicies"
        Effect   = "Allow"
        Action   = ["iam:GetPolicy", "iam:GetPolicyVersion"]
        Resource = local.aws_managed
      },
      {
        Sid         = "DenyIam"
        Effect      = "Deny"
        Action      = "iam:*"
        NotResource = concat(own, [local.aws_managed])
        Condition   = local.not_service_linked_role
      },
      {
        # Names are unique across paths: no squatting the gate's own names (future exec roles
        # and ceiling policies) under the ceiling's path.
        Sid      = "DenyGateNames"
        Effect   = "Deny"
        Action   = "iam:*"
        Resource = [for arn in own : "${trimsuffix(arn, "*")}${var.prefix}-*"]
      },
      {
        Sid       = "RequireBoundary"
        Effect    = "Deny"
        Action    = ["iam:CreateRole", "iam:PutRolePermissionsBoundary"]
        Resource  = "*"
        Condition = { StringNotEquals = { "iam:PermissionsBoundary" = local.ceiling_policy_arn[name] } }
      },
      {
        Sid      = "KeepBoundary"
        Effect   = "Deny"
        Action   = "iam:DeleteRolePermissionsBoundary"
        Resource = "*"
      },
      {
        # Within the boundary either way; this keeps holders from attaching policies of other
        # ceilings (and so blocking their deletion).
        Sid       = "AttachOwnOrAwsPolicies"
        Effect    = "Deny"
        Action    = "iam:AttachRolePolicy"
        Resource  = "*"
        Condition = { ArnNotLike = { "iam:PolicyARN" = [local.aws_managed, "arn:aws:iam::${local.account}:policy${local.iam_paths[name]}*"] } }
      },
    ]
  }
}

data "aws_iam_policy" "ceiling" {
  for_each = merge([
    for name, c in local.iam_ceilings : { for arn in c.policy_arns : "${name} ${arn}" => arn }
  ]...)
  arn = each.value
}

locals {
  iam_ceiling_policies = {
    for name, c in local.iam_ceilings : name => jsonencode({
      Version = "2012-10-17"
      Statement = [
        # Sids dropped: they must be unique, and the sources may repeat them.
        for s in concat(
          c.policy_json == null ? [] : flatten([jsondecode(c.policy_json).Statement]),
          flatten([for arn in c.policy_arns : jsondecode(data.aws_iam_policy.ceiling["${name} ${arn}"].policy).Statement]),
          local.iam_statements[name],
          local.guardrail_statements,
        ) : { for k, v in s : k => v if k != "Sid" }
      ]
    })
  }
}

resource "aws_iam_policy" "ceiling" {
  for_each = local.iam_ceiling_policies

  name        = "${var.prefix}-ceiling-${each.key}"
  description = "aws-gate ceiling ${each.key}: its exec role's only policy, and the permissions boundary of every role under ${local.iam_paths[each.key]}."
  policy      = each.value

  lifecycle {
    precondition {
      # jsonencode emits no whitespace, which IAM doesn't count either.
      condition     = length(each.value) <= 6144
      error_message = "Ceiling ${each.key}: its policy (ceiling, IAM rules and guardrails) exceeds IAM's 6,144-character managed policy limit. Use a smaller ceiling, or turn off iam."
    }
  }
}

# policy_json of a ceiling without IAM. A different name from the ceiling policy above, so
# turning iam off replaces that policy (which fails while roles use it as their boundary)
# instead of weakening the boundary in place.
resource "aws_iam_policy" "statements" {
  for_each = { for name, c in var.ceilings : name => c.policy_json if !c.iam && c.policy_json != null }

  name        = "${var.prefix}-policy-${each.key}"
  description = "aws-gate ceiling ${each.key}."
  policy      = each.value
}

resource "aws_iam_role_policy_attachment" "exec" {
  # Keys are known at plan time: "<ceiling>/ceiling" for an IAM ceiling; otherwise
  # "<ceiling>/guardrails", "<ceiling>/statements" (policy_json) and "<ceiling>/<arn>".
  for_each = merge([
    for name, c in var.ceilings : c.iam ? { "${name}/ceiling" = aws_iam_policy.ceiling[name].arn } : merge(
      { "${name}/guardrails" = aws_iam_policy.guardrails.arn },
      c.policy_json == null ? {} : { "${name}/statements" = aws_iam_policy.statements[name].arn },
      { for arn in c.policy_arns : "${name}/${arn}" => arn },
    )
  ]...)

  role       = aws_iam_role.exec[split("/", each.key)[0]].name
  policy_arn = each.value
}
