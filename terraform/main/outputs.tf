output "function_url" {
  description = "Gate Function URL (the client's AWS_GATE_URL)."
  value       = module.gate.function_url
}

output "ceilings" {
  description = "Per ceiling: its exec role, and for an IAM ceiling the path and permissions boundary to send token holders."
  value       = module.gate.ceilings
}

output "tokens_table" {
  description = "DynamoDB tokens table name."
  value       = module.data.tokens_table_name
}

output "ecr_repository_url" {
  description = "ECR repository URL for the gate/runner image."
  value       = module.gate.ecr_repository_url
}
