output "state_bucket" {
  description = "Name of the S3 bucket holding terraform/main state (<prefix>-tfstate-<account_id>)."
  value       = aws_s3_bucket.state.bucket
}

output "state_bucket_region" {
  description = "AWS region of the state bucket."
  value       = aws_s3_bucket.state.region
}
