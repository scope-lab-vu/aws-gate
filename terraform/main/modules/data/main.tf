# ---------------------------------------------------------------------------
# tokens: one item per token, keyed by token_id. Read by the gate
# (consistent GetItem) and written only by the admin CLI. No GSI: list scans.
# ---------------------------------------------------------------------------
resource "aws_dynamodb_table" "tokens" {
  name         = "${var.prefix}-tokens"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "token_id"

  deletion_protection_enabled = true

  attribute {
    name = "token_id"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }
}

# ---------------------------------------------------------------------------
# Function log groups: the gate's per-request audit trail. Kept here, outside
# module.gate, so the compromise response (destroy module.gate) keeps them.
# ---------------------------------------------------------------------------
resource "aws_cloudwatch_log_group" "this" {
  for_each = toset(["gate", "runner"])

  name              = "/aws/lambda/${var.prefix}-${each.key}"
  retention_in_days = var.log_retention_days
}
