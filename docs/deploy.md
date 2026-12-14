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
#    set the ceilings and reserved_concurrency as needed

# 3. First deploy: create the image repository, then build and push
make tf-bootstrap-ecr
make image                # content-tagged; skips the build if the tag is already in ECR

# 4. Deploy everything (both Lambdas pinned by image digest), then get the gate URL to
#    send to token holders
make tf-apply
terraform -chdir=terraform/main output -raw function_url

# 5. Verify (operator credentials; uses real instances with --dry-run)
make client
make e2e E2E_INSTANCE_ID=<instance> [E2E_OTHER_INSTANCE_ID=<another instance>] \
  [E2E_IAM_CEILING=<a ceiling with iam = true>]
```

The e2e tests issue tokens on the `default` ceiling, which must allow `ec2:StartInstances` on
the instance. With `E2E_IAM_CEILING` (an IAM ceiling other than `default` that allows the
same, `iam:CreateServiceLinkedRole` and `s3:ListAllMyBuckets`, as `PowerUserAccess` does),
they also create and delete a test role, instance profile, policy and service-linked role
under that ceiling, and the operator needs `iam:SimulatePrincipalPolicy`.

> [!NOTE]
> Upgrading from a version without ceilings: replace `ceiling_policy_statements` and
> `ceiling_policy_arns` in `terraform.tfvars` with `ceilings = { default = { ... } }`
> (Terraform only warns about the old names, and falls back to the EC2-only default). The
> apply replaces `<prefix>-exec` with `<prefix>-exec-default`; existing tokens use `default`.
> Ship the new image with that apply (`make image tf-apply`), and upgrade `aws-gate-admin`
> before revoking anything: older versions write revocations to `<prefix>-exec`.
> Terraform removes a role's policies one at a time, so while it replaces a role or switches
> a ceiling's `iam`, a live session can briefly have its ceiling without the guardrails. Make
> such changes while no one uses the gate.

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
> resources to the exec roles.
