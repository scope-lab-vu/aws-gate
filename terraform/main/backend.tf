terraform {
  # Partial backend config: bucket (<prefix>-tfstate-<account_id>), key and
  # region are passed by `make tf-init` from the prefix and the caller's
  # account, so nothing account-specific is committed. Locking uses an S3
  # lockfile next to the state object.
  backend "s3" {
    encrypt      = true
    use_lockfile = true
  }
}
