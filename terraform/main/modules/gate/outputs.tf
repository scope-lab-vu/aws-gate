output "function_url" {
  description = "Gate Function URL."
  value       = aws_lambda_function_url.gate.function_url
}

output "ceilings" {
  description = "Per ceiling: its exec role, and for an IAM ceiling the path and permissions boundary of the IAM resources its tokens manage."
  value = {
    for name, c in var.ceilings : name => {
      exec_role_arn = aws_iam_role.exec[name].arn
      iam_path      = c.iam ? local.iam_paths[name] : null
      boundary_arn  = c.iam ? aws_iam_policy.ceiling[name].arn : null
    }
  }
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
