# ceilings: validation, and that every ceiling form plans. No AWS credentials needed (mock
# provider, plan only). The inputs that matter are set here, so a local terraform.tfvars
# can't change the result.

mock_provider "aws" {
  # A managed policy whose Statement is an object, not a list, as some AWS documents are.
  override_data {
    target = module.gate.data.aws_iam_policy.ceiling
    values = { policy = "{\"Version\":\"2012-10-17\",\"Statement\":{\"Sid\":\"S\",\"Effect\":\"Allow\",\"NotAction\":\"iam:*\",\"Resource\":\"*\"}}" }
  }
}

variables {
  prefix    = "aws-gate"
  image_uri = "111122223333.dkr.ecr.us-east-1.amazonaws.com/aws-gate@sha256:0000000000000000000000000000000000000000000000000000000000000000"
  ceilings  = null
}

run "default_plans" {
  command = plan
}

run "every_form_plans" {
  command = plan
  variables {
    ceilings = {
      default = { policy_arns = ["arn:aws:iam::aws:policy/ReadOnlyAccess"] }
      both    = { policy_arns = ["arn:aws:iam::aws:policy/ReadOnlyAccess"], policy_json = "{\"Statement\":[]}" }
      teamx   = { policy_arns = ["arn:aws:iam::aws:policy/PowerUserAccess"], iam = true }
      teamy   = { policy_json = "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:*\",\"Resource\":\"*\"}]}", iam = true }
    }
  }

  assert {
    condition     = toset(keys(module.gate.ceilings)) == toset(["default", "both", "teamx", "teamy"])
    error_message = "every ceiling gets an exec role"
  }
  assert {
    condition     = module.gate.ceilings.teamx.iam_path == "/aws-gate/teamx/" && module.gate.ceilings.default.iam_path == null
    error_message = "only IAM ceilings have a path"
  }
}

run "rejects_empty" {
  command = plan
  variables {
    ceilings = {}
  }
  expect_failures = [var.ceilings]
}

run "rejects_bad_names" {
  command = plan
  variables {
    ceilings = { "team/x" = { policy_arns = ["arn:aws:iam::aws:policy/ReadOnlyAccess"] } }
  }
  expect_failures = [var.ceilings]
}

run "rejects_no_policy" {
  command = plan
  variables {
    ceilings = { default = { iam = true } }
  }
  expect_failures = [var.ceilings]
}

run "rejects_bad_policy_json" {
  command = plan
  variables {
    ceilings = { default = { policy_json = "{\"Effect\":\"Allow\"}" } }
  }
  expect_failures = [var.ceilings]
}

# Tokens of an IAM ceiling could rewrite it.
run "rejects_ceiling_policy_under_the_iam_path" {
  command = plan
  variables {
    ceilings = { default = { policy_arns = ["arn:aws:iam::111122223333:policy/aws-gate/teamx/mine"] } }
  }
  expect_failures = [var.ceilings]
}

# The runs below plan the gate module alone, so they can check its resources.

run "ceiling_policies_by_kind" {
  command = plan
  module {
    source = "./modules/gate"
  }
  variables {
    reserved_concurrency = 1
    tokens_table_name    = "aws-gate-tokens"
    tokens_table_arn     = "arn:aws:dynamodb:us-east-1:111122223333:table/aws-gate-tokens"
    log_groups = {
      for fn in ["gate", "runner"] : fn => {
        name = "/aws/lambda/aws-gate-${fn}"
        arn  = "arn:aws:logs:us-east-1:111122223333:log-group:/aws/lambda/aws-gate-${fn}"
      }
    }
    ceilings = {
      plain = { policy_json = "{\"Statement\":[]}" }
      teamx = { policy_json = "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:*\",\"Resource\":\"*\"}]}", iam = true }
    }
  }
  assert {
    condition     = keys(aws_iam_policy.ceiling) == ["teamx"] && strcontains(aws_iam_policy.ceiling["teamx"].policy, "/aws-gate/teamx/")
    error_message = "only the IAM ceiling gets a generated policy"
  }
  assert {
    condition     = keys(aws_iam_policy.statements) == ["plain"]
    error_message = "policy_json of a ceiling without IAM goes in its own, differently named policy"
  }
}

run "oversized_iam_ceiling" {
  command = plan
  module {
    source = "./modules/gate"
  }
  variables {
    reserved_concurrency = 1
    tokens_table_name    = "aws-gate-tokens"
    tokens_table_arn     = "arn:aws:dynamodb:us-east-1:111122223333:table/aws-gate-tokens"
    log_groups = {
      for fn in ["gate", "runner"] : fn => {
        name = "/aws/lambda/aws-gate-${fn}"
        arn  = "arn:aws:logs:us-east-1:111122223333:log-group:/aws/lambda/aws-gate-${fn}"
      }
    }
    ceilings = {
      big = {
        iam = true
        policy_json = jsonencode({ Statement = [
          for i in range(200) : { Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::b-${i}/*" }
        ] })
      }
    }
  }
  expect_failures = [aws_iam_policy.ceiling]
}
