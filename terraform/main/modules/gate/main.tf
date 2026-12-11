data "aws_caller_identity" "current" {}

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

# Backstop, not the boundary: explicit denies on control-plane services and
# on the gate's own resources, by real ARNs (layouts differ per service).
# Table write would un-revoke a token; ECR push or function code updates
# would run code as the gate role, which is the full ceiling.
resource "aws_iam_policy" "guardrails" {
  name        = "${var.prefix}-guardrails"
  description = "Explicit denies for aws-gate token sessions: control-plane services and the gate's own resources."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DenyControlPlane"
        Effect = "Deny"
        Action = [
          "iam:*",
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
            aws_ecr_repository.this.arn,
            data.aws_s3_bucket.state.arn,
            "${data.aws_s3_bucket.state.arn}/*",
          ],
          flatten([
            for fn in values(aws_lambda_function.this) : [fn.arn, "${fn.arn}:*"]
          ]),
          flatten([
            for lg in values(var.log_groups) : [lg.arn, "${lg.arn}:*"]
          ]),
        )
      },
    ]
  })
}

resource "aws_iam_role_policy_attachment" "exec" {
  # Keys are known at plan time: "ceiling" (the statements policy, when there is one),
  # "guardrails", and each ceiling_policy_arns entry by its ARN.
  for_each = merge(
    { guardrails = aws_iam_policy.guardrails.arn },
    length(var.ceiling_policy_statements) > 0 ? { ceiling = aws_iam_policy.ceiling[0].arn } : {},
    { for arn in var.ceiling_policy_arns : arn => arn },
  )

  role       = aws_iam_role.exec.name
  policy_arn = each.value
}
