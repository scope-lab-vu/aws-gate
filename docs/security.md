# Security model and limits

**What protects what:**

| Layer | What it does |
|---|---|
| Token policy (session policy) | What this token may do, enforced by IAM |
| Ceiling (`aws-gate-exec-<ceiling>`) | The most a token on that ceiling can get; one exec role per ceiling ([ceilings](admin.md#ceilings)) |
| `aws-gate-guardrails` | Explicit denies no token can override: IAM (except creating service-linked roles), `sts:*`, `organizations:*`, `account:*`, `cloudtrail:*`, `config:*`, `guardduty:*`, `securityhub:*`, `sso:*`, `sso-directory:*`, `identitystore:*`, `ram:*`; disabling or scheduling deletion of KMS keys; and everything on the gate's own resources (table, functions, image repo, logs, state) |
| `aws-gate-ceiling-<ceiling>` | On an IAM ceiling, in place of the guardrails policy: the exec role's only policy (ceiling, the same guardrails, and IAM under `/aws-gate/<ceiling>/` plus reading AWS managed policies), and the permissions boundary every role under that path must carry, so such a role can do no more than the token's ceiling ([details](admin.md#iam-ceilings)) |
| `aws-gate-revocations` | Denies for revoked tokens, by source identity, on every exec role |
| Trust policy on each exec role | Only the gate can assume it, and only with a `gk_*` session name and source identity |
| Runner isolation | The AWS CLI runs in its own Lambda with a logs-only role, so a command that breaks out of the CLI can't reach the gate's credentials |
| Runner lockdown | No `file://`/URL expansion, no high-level commands, plugins, aliases or help rendering, no `--debug`/`--endpoint-url`/`--profile`, no streaming operations |

**Limits to know:**

- **Revocation covers token holders, not a compromise of the gate itself.** Anyone holding
  the gate role's credentials could assume an exec role under a fresh name. The response is
  `make tf-destroy-gate` (see [Deploying](deploy.md)), which replaces every role, both
  functions and the image repository while keeping the tokens table and the log groups, then
  `make tf-bootstrap-ecr image tf-apply`. Revoked tokens stay revoked; reissue any token you believe was exposed. The gate
  URL changes, so send the new one to token holders. With IAM ceilings, the destroy can't
  delete a ceiling policy while roles use it as their boundary (expected; the next `tf-apply`
  updates it), and roles tokens made stay: review and delete them (CloudTrail shows which
  token made each).
- **Session policies don't restrict resource-based policies** (such as bucket policies) that
  name the session's ARN directly as principal.
- **Vended credentials last 30–60 minutes** (AWS caps role chaining at one hour). SDKs and
  Terraform refresh them automatically through `aws-gate vend`, so long runs keep working
  until the token is revoked, or until vend refuses with under 30 minutes left on the token.
- **The proxy speaks the AWS CLI v1 command set**, which gets no new services after
  2027-07-15. It doesn't support high-level commands (`s3 cp`, `s3 sync`, `ec2 wait`, …),
  streaming operations, `fileb://`, shorthand `@=file://`, or argument shortcuts other than
  EC2's; output is limited to roughly 3–5 MB and 25 seconds. Use vend for those.
- **`sts:*` is denied**, so `sts:DecodeAuthorizationMessage` isn't available, and workloads
  running as roles tokens made can't assume other roles. IAM is denied except creating
  service-linked roles and, on an IAM ceiling, its own path and reading AWS managed policies,
  so other Terraform `aws_iam_*` data sources fail in vend mode.
- **A token allowed to manage roles on an IAM ceiling can act with the whole ceiling**
  through the roles it makes, and keep that access after revocation. Ceilings cap power but
  don't isolate holders whose ceilings write the same resources. See
  [IAM ceilings](admin.md#iam-ceilings).

> [!CAUTION]
> **Never log tokens.** Keep them out of shell history and scripts; the client never takes a token as
> a command-line argument.
