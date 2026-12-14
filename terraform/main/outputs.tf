output "function_url" {
  description = "Gate Function URL (the client's AWS_GATE_URL)."
  value       = module.gate.function_url
}

output "exec_role_arn" {
  description = "ARN of the exec (ceiling) role every token session assumes."
  value       = module.gate.exec_role_arn
}

output "tokens_table" {
  description = "DynamoDB tokens table name."
  value       = module.data.tokens_table_name
}

output "ecr_repository_url" {
  description = "ECR repository URL for the gate/runner image."
  value       = module.gate.ecr_repository_url
}

output "token_iam_prefix" {
  description = "Name prefix of the IAM roles, instance profiles and policies tokens may manage (null when off)."
  value       = var.token_iam_prefix
}

output "token_iam_boundary_arn" {
  description = "Permissions boundary every role under token_iam_prefix must carry; send it to token holders with the prefix."
  value       = module.gate.token_iam_boundary_arn
}
