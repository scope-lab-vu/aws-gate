output "tokens_table_name" {
  description = "Name of the DynamoDB tokens table."
  value       = aws_dynamodb_table.tokens.name
}

output "tokens_table_arn" {
  description = "ARN of the DynamoDB tokens table."
  value       = aws_dynamodb_table.tokens.arn
}

output "log_groups" {
  description = "Log group name and ARN per function (gate, runner)."
  value       = { for k, lg in aws_cloudwatch_log_group.this : k => { name = lg.name, arn = lg.arn } }
}
