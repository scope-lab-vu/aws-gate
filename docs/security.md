# Security model and limits

**What protects what:**

| Layer | What it does |
|---|---|
| Token policy (session policy) | What this token may do, enforced by IAM |
| `aws-gate-ceiling` | The most any token can get ([changing it](admin.md#changing-the-ceiling)) |
| `aws-gate-guardrails` | Explicit denies no token can override: `iam:*`, `sts:*`, `organizations:*`, `account:*`, `cloudtrail:*`, `config:*`, `guardduty:*`, `securityhub:*`, `sso:*`, `sso-directory:*`, `identitystore:*`, `ram:*`; disabling or scheduling deletion of KMS keys; and everything on the gate's own resources (table, functions, image repo, logs, state) |
| `aws-gate-revocations` | Per-session denies for revoked tokens |
| Trust policy on `aws-gate-exec` | Only the gate can assume it, and only with a `gk_*` session name and source identity |
| Runner isolation | The AWS CLI runs in its own Lambda with a logs-only role, so a command that breaks out of the CLI can't reach the gate's credentials |
| Runner lockdown | No `file://`/URL expansion, no high-level commands, plugins, aliases or help rendering, no `--debug`/`--endpoint-url`/`--profile`, no streaming operations |

**Limits to know:**

- **Revocation covers token holders, not a compromise of the gate itself.** Anyone holding
  the gate role's credentials could assume the exec role under a fresh name. The response is
  `make tf-destroy-gate` (see [Deploying](deploy.md)), which replaces every role, both
  functions and the image repository while keeping the tokens table and the log groups, then
  `make tf-bootstrap-ecr image tf-apply`. Revoked tokens stay revoked; reissue any token you believe was exposed. The gate
  URL changes, so send the new one to token holders.
- **Session policies don't restrict resource-based policies** (such as bucket policies) that
  name the session's ARN directly as principal.
- **Vended credentials last 30–60 minutes** (AWS caps role chaining at one hour). SDKs and
  Terraform refresh them automatically through `aws-gate vend`, so long runs keep working
  until the token is revoked, or until vend refuses with under 30 minutes left on the token.
- **The proxy speaks the AWS CLI v1 command set**, which gets no new services after
  2027-07-15. It doesn't support high-level commands (`s3 cp`, `s3 sync`, `ec2 wait`, …),
  streaming operations, `fileb://`, shorthand `@=file://`, or argument shortcuts other than
  EC2's; output is limited to roughly 3–5 MB and 25 seconds. Use vend for those.
- **`sts:*` is denied**, so `sts:DecodeAuthorizationMessage` isn't available. `iam:*` is
  denied, so Terraform `aws_iam_*` data sources fail in vend mode.

> [!CAUTION]
> **Never log tokens.** Keep them out of shell history and scripts; the client never takes a token as
> a command-line argument.
