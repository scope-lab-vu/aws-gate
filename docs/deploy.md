# Deploying

The gate is deployed per AWS account with Terraform.

Prerequisites: Terraform ≥ 1.11, the AWS CLI, Docker with buildx, uv, Go (for
`make client`), and operator credentials in the target account that can manage IAM roles and
policies, Lambda, ECR, DynamoDB, CloudWatch Logs and S3. The account needs at least 100 unreserved Lambda
concurrency left after reserving `2 × reserved_concurrency`.

> [!IMPORTANT]
> **Check that public Function URLs are allowed.** The gate is reached through a Lambda Function URL with auth type
> `NONE`; the bearer token is the authentication. That needs a resource policy granting
> principal `*`. Some organizations block that with service control policies, or flag it if
> they run AWS Security Hub (control Lambda.1). Before the first deploy, create a throwaway
> Function URL in the target account with both permissions (`lambda:InvokeFunctionUrl`, and
> `lambda:InvokeFunction` with `--invoked-via-function-url`) and `curl` it. If public Function
> URLs aren't allowed, aws-gate doesn't support another front end yet; you would need to add an API Gateway REST
> API yourself.

```bash
# 1. One-time per account: Terraform state bucket <prefix>-tfstate-<account id> (S3 native
#    locking). The bootstrap stack's own state stays local, in a workspace named after the
#    account; the bucket only needs creating once.
make tf-bootstrap

# 2. Configure
cp terraform/main/terraform.tfvars.example terraform/main/terraform.tfvars
#    set the ceiling (ceiling_policy_statements, ceiling_policy_arns) and
#    reserved_concurrency as needed

# 3. First deploy: create the image repository, then build and push
make tf-bootstrap-ecr
make image                # content-tagged; skips the build if the tag is already in ECR

# 4. Deploy everything (both Lambdas pinned by image digest), then get the gate URL to
#    send to token holders
make tf-apply
terraform -chdir=terraform/main output -raw function_url

# 5. Verify (operator credentials; uses real instances with --dry-run)
make client
make e2e E2E_INSTANCE_ID=<instance> [E2E_OTHER_INSTANCE_ID=<another instance>]
```

With `token_iam_prefix` set, `make e2e` also creates and deletes test roles under the prefix,
and the operator needs `iam:SimulatePrincipalPolicy`.

All targets take `PREFIX=` and `REGION=` (defaults `aws-gate`, `us-east-1`).
Every target acts on the account of your current AWS credentials, so to deploy to several
accounts, switch credentials (for example `AWS_PROFILE`) and run the same steps. `terraform.tfvars`
applies to every account.

> [!TIP]
> To ship new code, commit it, then run `make image && make tf-apply`. Commits that change only
> Terraform or docs keep the same image tag and cause no Lambda update.
> The image repository keeps the 3 newest images, so the previous two stay available for a
> rollback.

> [!WARNING]
> Terraform never manages the `aws-gate-revocations` inline policy, so applies never undo a
> revocation. Don't add `inline_policy`, `managed_policy_arns`, or the `*_exclusive` IAM
> resources to the exec role.
