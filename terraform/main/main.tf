# First deploy order (Makefile targets):
#   make tf-init           backend from the prefix and the caller's account
#   make tf-bootstrap-ecr  targeted apply of module.gate.aws_ecr_repository.this
#   make image             build and push the image by content tag
#   make tf-apply          full apply with image_uri=<repo>@sha256:...

module "data" {
  source             = "./modules/data"
  prefix             = var.prefix
  log_retention_days = var.log_retention_days
}

module "gate" {
  source = "./modules/gate"

  prefix                    = var.prefix
  image_uri                 = var.image_uri
  reserved_concurrency      = var.reserved_concurrency
  ceiling_policy_statements = var.ceiling_policy_statements
  ceiling_policy_arns       = var.ceiling_policy_arns
  token_iam_prefix          = var.token_iam_prefix

  tokens_table_name = module.data.tokens_table_name
  tokens_table_arn  = module.data.tokens_table_arn
  log_groups        = module.data.log_groups
}
