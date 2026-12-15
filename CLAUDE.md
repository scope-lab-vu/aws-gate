# Repo guidance for AI assistants

aws-gate gives someone scoped access to an AWS account through a bearer token that carries an
IAM policy. The gate assumes the exec role of the token's ceiling (`aws-gate-exec-<ceiling>`)
with the token's policy as an STS session policy, so AWS IAM enforces every token. See
[README.md](README.md) and [docs/](docs/) for how it works and is used.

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
  (mock provider) for variable validation and the ceiling policies

## Invariants

- IAM is the only policy engine; the gate never evaluates policies itself.
- Terraform must never manage the `aws-gate-revocations` inline policy on the exec roles
  (`tests/admin/test_terraform.py` enforces this), or an apply would undo revocations.
- Every exec session's name and source identity is the token id, so it can be revoked.
- The runner runs untrusted command lines and holds no permissions beyond its own logs.
- Never log tokens, credentials, command arguments or output.
- On an IAM ceiling, tokens change IAM only under the path `/<prefix>/<ceiling>/`, and every
  role there carries the ceiling's policy, which holds every guardrail, as its boundary. Exec
  roles never carry a path, tag or boundary. Never describe IAM on a ceiling as a narrow
  grant: it reaches the whole ceiling. Ceilings cap power; they don't isolate holders whose
  ceilings write the same resources.

## Checks

- `make fmt lint test` (needs Terraform; its tests use their own data dir, never a
  deployment's backend). Unit tests run without AWS credentials. The runner tests run in their
  own pytest session because importing the AWS CLI replaces `botocore` for the process.
- `make e2e` runs against a deployed stack; see [docs/deploy.md](docs/deploy.md).
- The image tag hashes the committed source at HEAD, so commit before `make image`.
