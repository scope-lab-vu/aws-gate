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
# Function roles. The gate reads tokens, assumes exec and invokes the runner.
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
        Resource = aws_iam_role.exec.arn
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
        GATE_TABLE           = var.tokens_table_name
        GATE_EXEC_ROLE_ARN   = aws_iam_role.exec.arn
        GATE_RUNNER_FUNCTION = "${var.prefix}-runner"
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
# Exec (ceiling) role. Every token session assumes it with the token's policy
# as an STS session policy. The trust policy admits only the gate role, and
# only with RoleSessionName and SourceIdentity both set to a token id, so a
# code path that forgets either fails instead of minting an unrevocable
# session. Both actions are required to pass SourceIdentity.
#
# The admin CLI owns one inline deny policy on this role (the token
# revocation list). Terraform must never own it: policies are attached here
# only with the non-exclusive attachment resource below, never through role
# arguments or the exclusive-set resources, which would delete that policy on
# the next apply and silently un-revoke every token. force_detach_policies
# lets terraform destroy (the compromise response) remove the unmanaged
# inline policy instead of failing with DeleteConflict.
# ---------------------------------------------------------------------------
resource "aws_iam_role" "exec" {
  name                  = "${var.prefix}-exec"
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

resource "aws_iam_policy" "ceiling" {
  count = length(var.ceiling_policy_statements) > 0 ? 1 : 0

  name        = "${var.prefix}-ceiling"
  description = "Upper bound of every aws-gate token session."

  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = var.ceiling_policy_statements
  })
}

moved {
  from = aws_iam_policy.ceiling
  to   = aws_iam_policy.ceiling[0]
}

# ---------------------------------------------------------------------------
# Guardrails: the backstop. Explicit denies on control-plane services and on
# the gate's own resources (ARN layouts differ per service). The function and
# repository ARNs are built from their names, not taken from the resources, so
# the boundary (which holds these statements) depends on nothing the
# compromise response destroys: IAM won't delete it while token roles use it,
# and that failure must not stop the rest of the destroy. Table
# write would un-revoke a token; ECR push or function code updates would run
# code as the gate role, which is the full ceiling.
#
# IAM is denied except service-linked roles (AWS fixes their permissions)
# and, when token_iam_prefix is set, roles, instance profiles and managed
# policies whose names start with it, at path /. A role there must carry the boundary policy
# before any change to its permissions or trust, and can't lose it. IAM's
# iam:PermissionsBoundary key covers those role actions but not PassRole or
# instance profile and managed policy writes, which the name scope covers.
# ---------------------------------------------------------------------------
locals {
  account      = data.aws_caller_identity.current.account_id
  region       = data.aws_region.current.region
  token_iam_on = var.token_iam_prefix != null
  iam_types    = ["role", "instance-profile", "policy"]
  token_iam_resources = local.token_iam_on ? [
    for type in local.iam_types : "arn:aws:iam::${local.account}:${type}/${var.token_iam_prefix}*"
  ] : []
  token_iam_roles = try(local.token_iam_resources[0], null) # role/<prefix>*
  boundary_name   = "${var.prefix}-boundary"
  boundary_arn    = "arn:aws:iam::${local.account}:policy/${local.boundary_name}"
  # Only CreateServiceLinkedRole carries iam:AWSServiceName, so this exempts exactly it. Never
  # exempt IAM actions with NotAction instead: in a Deny it matches every other service too.
  not_service_linked_role = { Null = { "iam:AWSServiceName" = "true" } }

  guardrail_statements = concat(
    [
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
        Sid       = "DenyIam"
        Effect    = "Deny"
        Action    = "iam:*"
        Condition = local.not_service_linked_role
        # One value type for both branches: conditional objects with different keys don't type-check.
        (local.token_iam_on ? "NotResource" : "Resource") = coalescelist(local.token_iam_resources, ["*"])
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
    ],
    [
      for s in [
        {
          # A role without a boundary has no iam:PermissionsBoundary key, and a negated
          # operator matches a missing key, so roles made elsewhere stay untouchable.
          Sid    = "DenyRoleChangesWithoutBoundary"
          Effect = "Deny"
          Action = [
            "iam:CreateRole",
            "iam:PutRolePermissionsBoundary",
            "iam:PutRolePolicy",
            "iam:DeleteRolePolicy",
            "iam:AttachRolePolicy",
            "iam:DetachRolePolicy",
            "iam:UpdateAssumeRolePolicy",
            "iam:UpdateRole",
            "iam:UpdateRoleDescription",
            "iam:DeleteRole",
          ]
          Resource  = local.token_iam_roles
          Condition = { StringNotEquals = { "iam:PermissionsBoundary" = local.boundary_arn } }
        },
        {
          # IAM's * matches across /, so role/<p>* also matches role/<p>x/AnyName: deny every
          # path but /, or a token could take any free name (names are unique across paths).
          Sid       = "DenyIamPaths"
          Effect    = "Deny"
          Action    = "iam:*"
          Condition = local.not_service_linked_role
          Resource  = [for type in local.iam_types : "arn:aws:iam::${local.account}:${type}/*/*"]
        },
        {
          Sid      = "KeepBoundary"
          Effect   = "Deny"
          Action   = "iam:DeleteRolePermissionsBoundary"
          Resource = local.token_iam_roles
        },
      ] : s if local.token_iam_on
    ],
  )
}

resource "aws_iam_policy" "guardrails" {
  name        = "${var.prefix}-guardrails"
  description = "Explicit denies for aws-gate token sessions: IAM and other control-plane services, and the gate's own resources."

  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.guardrail_statements
  })
}

# ---------------------------------------------------------------------------
# Token IAM (only with token_iam_prefix). token-iam lets exec sessions manage
# the prefix. boundary is the most an exec session can do, as one policy: the
# permissions boundary of every role a token makes, so such a role stays within
# exec's reach, guardrails included. It copies the ceiling ARN documents at
# apply time, so it is never attached to exec (a narrowed ceiling policy would
# not narrow exec until the next apply).
# ---------------------------------------------------------------------------
data "aws_iam_policy" "ceiling" {
  for_each = local.token_iam_on ? toset(var.ceiling_policy_arns) : toset([])
  arn      = each.value
}

locals {
  token_iam_statement = { Sid = "TokenIam", Effect = "Allow", Action = "iam:*", Resource = local.token_iam_resources }
  boundary_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      # Sids dropped: they must be unique, and the sources may repeat them.
      for s in concat(
        var.ceiling_policy_statements,
        flatten([for doc in values(data.aws_iam_policy.ceiling) : jsondecode(doc.policy).Statement]),
        [local.token_iam_statement],
        local.guardrail_statements,
      ) : { for k, v in s : k => v if k != "Sid" }
    ]
  })
}

resource "aws_iam_policy" "token_iam" {
  count = local.token_iam_on ? 1 : 0

  name        = "${var.prefix}-token-iam"
  description = "Lets aws-gate token sessions manage IAM resources under token_iam_prefix (the guardrails require the boundary)."

  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [local.token_iam_statement]
  })
}

resource "aws_iam_policy" "boundary" {
  count = local.token_iam_on ? 1 : 0

  name        = local.boundary_name
  description = "Most an aws-gate token session can do; the permissions boundary of every role a token makes."

  policy = local.boundary_policy

  lifecycle {
    precondition {
      # jsonencode emits no whitespace, which IAM doesn't count either.
      condition     = length(local.boundary_policy) <= 6144
      error_message = "The boundary (ceiling + guardrails) exceeds IAM's 6,144-character managed policy limit: use a smaller ceiling to enable token_iam_prefix."
    }
  }
}

resource "aws_iam_role_policy_attachment" "exec" {
  # Keys are known at plan time: "ceiling" (the statements policy, when there is one),
  # "guardrails", "token_iam" (with token_iam_prefix) and each ceiling_policy_arns entry by its ARN.
  for_each = merge(
    { guardrails = aws_iam_policy.guardrails.arn },
    length(var.ceiling_policy_statements) > 0 ? { ceiling = aws_iam_policy.ceiling[0].arn } : {},
    local.token_iam_on ? { token_iam = aws_iam_policy.token_iam[0].arn } : {},
    { for arn in var.ceiling_policy_arns : arn => arn },
  )

  role       = aws_iam_role.exec.name
  policy_arn = each.value
}
