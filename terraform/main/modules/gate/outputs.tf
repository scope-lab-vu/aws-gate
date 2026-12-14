output "function_url" {
  description = "Gate Function URL."
  value       = aws_lambda_function_url.gate.function_url
}

output "exec_role_arn" {
  description = "ARN of the exec (ceiling) role."
  value       = aws_iam_role.exec.arn
}

output "ecr_repository_url" {
  description = "ECR repository URL for the gate/runner image."
  value       = aws_ecr_repository.this.repository_url
}

output "gate_function_name" {
  description = "Name of the gate Lambda function."
  value       = aws_lambda_function.this["gate"].function_name
}

output "runner_function_name" {
  description = "Name of the runner Lambda function."
  value       = aws_lambda_function.this["runner"].function_name
}

output "token_iam_boundary_arn" {
  description = "Permissions boundary every role under token_iam_prefix must carry (null when off)."
  value       = one(aws_iam_policy.boundary[*].arn)
}
