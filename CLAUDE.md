# Repo guidance for AI assistants

## What this is

aws-gate gives someone narrowly scoped access to an AWS account through a bearer token
(`gk_<id>.<secret>`) that carries an IAM policy. The token holder runs AWS CLI commands
through the gate (**proxy**) or exchanges the token for short-lived credentials (**vend**).
The gate never evaluates policies itself: it assumes the `aws-gate-exec` role with the
token's policy as an STS session policy, so AWS IAM enforces every token.

Human-facing docs: [README.md](README.md) (overview), [docs/client.md](docs/client.md)
(token holders), [docs/admin.md](docs/admin.md) (issuing and managing tokens),
[docs/security.md](docs/security.md), [docs/deploy.md](docs/deploy.md),
[CONTRIBUTING.md](CONTRIBUTING.md).

## CRITICAL: this repo is meant to be public

Write every committed line as if the repo were already public. **Never** put identifiable or
deployment-specific data in code, tests, fixtures, docs, commit messages, issues or PRs:

- Personal names, email addresses, usernames, AWS profile or SSO session names
- AWS account IDs and names, organization, team or project names
- Instance IDs, Function URLs, ARNs, bucket names or any other ID from a real deployment
- Token ids or secrets, credentials, request IDs, CloudTrail output from a real account
- Links to other private repositories

Use placeholders: `111122223333`, `i-0abc123def4567890`, `gk_xxxx`, `alex`,
`<operator-profile>`, `https://<id>.lambda-url.us-east-1.on.aws/`. Per-deployment settings go
in the gitignored `terraform/main/terraform.tfvars`; policies handed to people go in the
gitignored `policies/`. If unsure whether something is sensitive, leave it out and ask.

## Repo layout

- [src/aws_gate/](src/aws_gate/): `tokens.py` (token format, hashing, shared by gate and
  admin) and `admin.py` (`aws-gate-admin`: create, list, show, revoke, revoke-all, and the
  revocation deny-list rebuild).
- [src/aws_gate_lambda/](src/aws_gate_lambda/): `app.py` (gate handler, `/cli` and `/vend`),
  `session.py` (token checks and the exec-role assume), `cli.py` (`/cli`: hands the command
  to the runner), `vend.py`, and `runner.py` (the runner Lambda: a locked-down AWS CLI v1).
- [cmd/aws-gate/](cmd/aws-gate/): the Go client, one `main.go`, no third-party dependencies.
- [terraform/bootstrap/](terraform/bootstrap/): state bucket.
  [terraform/main/](terraform/main/): `data` module (tokens table, log groups) and `gate`
  module (both Lambdas, Function URL, roles, ceiling, guardrails).
- [tests/](tests/): `gate`, `admin` (including `test_terraform.py`), `runner`, `e2e`.

## Security invariants

These are the reason the project exists. A change that weakens one needs an explicit reason
in the PR, not a side effect.

- **IAM is the only policy engine.** Never add permission checks in the gate that try to
  mirror or pre-empt IAM.
- **Terraform never owns the `aws-gate-revocations` inline policy.** No `inline_policy`,
  `managed_policy_arns` or `*_exclusive` IAM resources on the exec role, or an apply would
  undo revocations. `tests/admin/test_terraform.py` enforces this.
- **Every exec session carries the token id** as both RoleSessionName and SourceIdentity.
  The trust policy needs two statements: `sts:RoleSessionName` isn't in the request context
  when `sts:SetSourceIdentity` is evaluated.
- **Guardrails only get stricter by default.** Loosening one (for example allowing
  `iam:PassRole`) lets a token act beyond revocation's reach; call it out in docs/admin.md.
- **The runner holds nothing.** It runs untrusted command lines in its own Lambda with a
  logs-only role, its own log group, and an environment stripped of profiles and config.
- **Never log tokens, credentials, command arguments or output.** The gate logs one line per
  request: token id, owner, service and command, outcome.

## Working in this repo

- Python 3.12 with uv; Go 1.26; Terraform ≥ 1.11.
- `make fmt lint test` before declaring a change done. `make test` runs two pytest sessions
  because importing the AWS CLI redirects `import botocore` for the whole process
  (`tests/runner` can't share a process with the rest), then `go test`.
- Unit tests must pass with no AWS credentials and with `AWS_PROFILE` unset.
- `make e2e E2E_INSTANCE_ID=<instance>` runs against a deployed stack with operator
  credentials; mutating EC2 calls use `--dry-run`. Revocation checks must open a new
  connection per poll: AWS services can keep authorizing an already-open connection for a
  few minutes after a revoke.
- The image tag is a content hash of `src/`, `pyproject.toml`, `uv.lock` and the Dockerfile
  **at HEAD**, so commit before `make image`. Docs-only and Terraform-only commits don't
  change the tag.
- Changing the exec role's trust policy may need
  `terraform apply -replace=module.gate.aws_iam_role.exec` (plus its policy attachments) if
  the operator can't call `iam:UpdateAssumeRolePolicy`. A replaced role gets a new RoleId, so
  rebuild the deny list afterwards by re-running `aws-gate-admin revoke` on any revoked token.
- `main` requires a pull request; work on a branch.

## Conventions

- Prefer editing existing files; no speculative abstractions, feature flags or shims.
- Comments only for the non-obvious *why*.
- Pin GitHub Actions by commit SHA with the version in a comment, and base images by digest.
- Docs are written for someone arriving cold: introduce a term before using it, keep the
  README an overview and put detail in `docs/`. Use GitHub callouts (`> [!NOTE]` etc.) only
  where something genuinely needs calling out.
- No attribution lines (Co-Authored-By, "generated with") in commits or PRs.
