# Repo guidance for AI assistants

aws-gate gives someone scoped access to an AWS account through a bearer token that carries an
IAM policy. The gate assumes the `aws-gate-exec` role with the token's policy as an STS
session policy, so AWS IAM enforces every token. See [README.md](README.md) and
[docs/](docs/) for how it works and is used.

## This repo is public

Never commit deployment-specific data: account IDs, instance IDs, Function URLs, ARNs,
profile names, personal or organization names, token ids or secrets. Use placeholders such as
`111122223333`, `i-0abc123def4567890` and `gk_xxxx`. Per-deployment settings belong in the
gitignored `terraform/main/terraform.tfvars`.

## Layout

- `src/aws_gate/`: token format and the `aws-gate-admin` CLI
- `src/aws_gate_lambda/`: gate Lambda (`/cli`, `/vend`) and runner Lambda (locked-down AWS CLI v1)
- `cmd/aws-gate/`: Go client; `install.sh` installs its release build
- `skills/aws-gate/`: agent skill for token holders; keep it in step with `docs/client.md`
- `terraform/`: state bucket (`bootstrap`) and the stack (`main`)
- `tests/`: `gate`, `admin`, `runner`, `e2e`; `terraform/main/tests/`: `terraform test`
  (mock provider) for variable validation

## Invariants

- IAM is the only policy engine; the gate never evaluates policies itself.
- Terraform must never manage the `aws-gate-revocations` inline policy on the exec role
  (`tests/admin/test_terraform.py` enforces this), or an apply would undo revocations.
- Every exec session's name and source identity is the token id, so it can be revoked.
- The runner runs untrusted command lines and holds no permissions beyond its own logs.
- Never log tokens, credentials, command arguments or output.
- With `token_iam_prefix`, tokens change IAM only under the prefix at path `/`, and a role
  there can't change without the boundary, which holds every guardrail. IAM under the prefix
  equals the whole ceiling, so it is documented as such, never as a narrow grant.

## Checks

- `make fmt lint test` (needs Terraform; its tests use their own data dir, never a
  deployment's backend). Unit tests run without AWS credentials. The runner tests run in their
  own pytest session because importing the AWS CLI replaces `botocore` for the process.
- `make e2e` runs against a deployed stack; see [docs/deploy.md](docs/deploy.md).
- The image tag hashes the committed source at HEAD, so commit before `make image`.
