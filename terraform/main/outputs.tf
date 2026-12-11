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
