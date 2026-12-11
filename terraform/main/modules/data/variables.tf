variable "prefix" {
  description = "Name prefix. The table is <prefix>-tokens."
  type        = string
}

variable "log_retention_days" {
  description = "CloudWatch log retention in days for both functions."
  type        = number
}
