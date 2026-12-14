# token_iam_prefix: validation, and that the boundary plans with every ceiling form. No AWS
# credentials needed (mock provider, plan only). The inputs that matter are set here, so a
# local terraform.tfvars can't change the result.

mock_provider "aws" {
  # A managed policy whose Statement is an object, not a list, as some AWS documents are.
  override_data {
    target = module.gate.data.aws_iam_policy.ceiling
    values = { policy = "{\"Version\":\"2012-10-17\",\"Statement\":{\"Sid\":\"S\",\"Effect\":\"Allow\",\"NotAction\":\"iam:*\",\"Resource\":\"*\"}}" }
  }
}

variables {
  prefix                    = "aws-gate"
  image_uri                 = "111122223333.dkr.ecr.us-east-1.amazonaws.com/aws-gate@sha256:0000000000000000000000000000000000000000000000000000000000000000"
  ceiling_policy_statements = null
  ceiling_policy_arns       = []
  token_iam_prefix          = null
}

run "valid_prefix_plans" {
  command = plan
  variables {
    token_iam_prefix = "gated-"
  }
}

run "valid_prefix_with_ceiling_arns" {
  command = plan
  variables {
    token_iam_prefix          = "gated-"
    ceiling_policy_statements = []
    ceiling_policy_arns       = ["arn:aws:iam::aws:policy/PowerUserAccess"]
  }
}

run "off" {
  command = plan
}

# IAM's * matches across /: these would reach AWS's own paths or the gate's roles.
run "rejects_aws_paths" {
  command = plan
  variables {
    token_iam_prefix = "aw"
  }
  expect_failures = [var.token_iam_prefix]
}

run "rejects_aws_any_case" {
  command = plan
  variables {
    token_iam_prefix = "AWSx"
  }
  expect_failures = [var.token_iam_prefix]
}

run "rejects_service_role_path" {
  command = plan
  variables {
    token_iam_prefix = "service"
  }
  expect_failures = [var.token_iam_prefix]
}

run "rejects_gate_names" {
  command = plan
  variables {
    token_iam_prefix = "GATE-x"
    prefix           = "gate"
  }
  expect_failures = [var.token_iam_prefix]
}

run "rejects_prefix_of_gate_names" {
  command = plan
  variables {
    token_iam_prefix = "ga"
    prefix           = "gate"
  }
  expect_failures = [var.token_iam_prefix]
}

run "rejects_paths" {
  command = plan
  variables {
    token_iam_prefix = "a/b"
  }
  expect_failures = [var.token_iam_prefix]
}

run "rejects_wildcard" {
  command = plan
  variables {
    token_iam_prefix = "x*"
  }
  expect_failures = [var.token_iam_prefix]
}

run "rejects_ceiling_policy_under_prefix" {
  command = plan
  variables {
    token_iam_prefix          = "gated-"
    ceiling_policy_statements = []
    ceiling_policy_arns       = ["arn:aws:iam::111122223333:policy/Gated-ceiling"]
  }
  expect_failures = [var.token_iam_prefix]
}

