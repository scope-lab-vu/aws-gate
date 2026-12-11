# aws-gate

Give someone narrowly scoped access to an AWS account without creating an IAM user or an
Identity Center login for them.

An admin issues a **bearer token** that carries an **IAM policy**. The token holder uses it
in one of two ways:

- **Proxy**: type ordinary AWS CLI commands with `aws-gate` in place of `aws`. The command
  runs inside AWS, and credentials never leave it.
- **Vend**: exchange the token for short-lived AWS credentials, which work with the real AWS
  CLI, SDKs and Terraform.

The gate doesn't evaluate policies itself. Every request assumes a ceiling role with the
token's policy attached as an STS session policy, so **AWS IAM enforces each token**:
wildcards, conditions, tags and explicit denies all behave exactly as in IAM. One `revoke`
cuts off a token's proxy access and any credentials it was vended.

## Contents

- [Architecture](#architecture)
- [Using a token](#using-a-token)
- [Issuing tokens](#issuing-tokens)
- [Security model and limits](#security-model-and-limits)
- [Deploying](#deploying)
- [Development](#development)

## Architecture

```mermaid
flowchart LR
    subgraph laptop["Token holder's machine"]
        cli["aws-gate (Go binary)"]
        awscli["AWS CLI / SDK / Terraform<br/>(vend mode)"]
    end

    subgraph admin["Admin's machine"]
        admincli["aws-gate-admin<br/>(operator credentials)"]
    end

    subgraph aws["AWS account"]
        url["Function URL<br/>(bearer-token auth)"]
        gate["Lambda: aws-gate-gate"]
        runner["Lambda: aws-gate-runner<br/>(logs-only role, locked-down AWS CLI)"]
        ddb[("DynamoDB<br/>aws-gate-tokens")]
        sts["STS AssumeRole<br/>Policy = token policy<br/>SessionName = SourceIdentity = token id"]
        subgraph exec["IAM role: aws-gate-exec"]
            ceiling["aws-gate-ceiling<br/>(max any token can get)"]
            guard["aws-gate-guardrails<br/>(explicit denies)"]
            revs["aws-gate-revocations<br/>(inline deny, admin-managed)"]
        end
        services["AWS services"]
    end

    cli -- "HTTPS + Bearer token" --> url --> gate
    gate -- "verify token" --> ddb
    gate -- "assume, narrowed" --> sts --> exec
    gate -- "proxy: args + narrowed creds" --> runner --> services
    gate -. "vend: temp creds" .-> cli
    awscli -- "narrowed creds" --> services
    admincli -- "create / revoke tokens" --> ddb
    admincli -- "rebuild deny list" --> revs
```

**How a request flows:**

1. The client sends the request with `Authorization: Bearer gk_…`.
2. The gate checks the token in DynamoDB: secret hash, status, expiry, and whether the token
   allows this mode.
3. The gate assumes `aws-gate-exec` with the token's policy as a session policy. The session's
   permissions are the **intersection** of the exec role and the token policy.
4. **Proxy:** the gate passes the command line and the narrowed credentials to the runner,
   which runs a locked-down AWS CLI v1 and returns its output. **Vend:** the gate returns the
   credentials to the caller.

The roles keep powers apart:

- **`aws-gate-gate`** can only read the tokens table, assume the exec role and invoke the
  runner.
- **`aws-gate-runner`** can only write its own logs. It runs the token holder's command line,
  so it holds nothing worth stealing.
- **`aws-gate-exec`** is the ceiling. Only the gate can assume it, and only with a session name
  and source identity of the form `gk_*`. Every session therefore carries the token id and can
  be revoked.

## Using a token

See **[docs/client.md](docs/client.md)** for installing the client, setting up the token,
proxy examples, vend mode and what errors mean. In short:

```bash
aws-gate ec2 describe-instances --instance-ids i-0abc123def4567890
aws-gate ec2 start-instances --instance-ids i-0abc123def4567890
```

## Issuing tokens

Issuing needs operator credentials for the account with `dynamodb:PutItem`, `GetItem`,
`UpdateItem` and `Scan` on the tokens table, `iam:GetRole`, `iam:PutRolePolicy` and
`iam:DeleteRolePolicy` on the exec role, and `access-analyzer:ValidatePolicy`.

```bash
uv tool install "git+https://github.com/scope-lab-vu/aws-gate.git"
export AWS_PROFILE=<operator-profile>
```

All admin commands take `--prefix` (default `aws-gate`) and `--region`. Resource names
derive from them. `--region` defaults to your AWS config, not to the deploy default: pass
the same region you deployed with (`REGION=` for `make`, default `us-east-1`).

### 1. Write the token's policy

The policy is an ordinary IAM identity policy. It can only **narrow** the ceiling (see
[Changing the ceiling](#changing-the-ceiling)), so anything outside the ceiling is denied no
matter what the token says.

Example: start, stop and reboot one instance, and list instances:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["ec2:StartInstances", "ec2:StopInstances", "ec2:RebootInstances"],
      "Resource": "arn:aws:ec2:us-east-1:111122223333:instance/i-0abc123def4567890"
    },
    { "Effect": "Allow", "Action": "ec2:DescribeInstances", "Resource": "*" }
  ]
}
```

Rules for policies:
- At most 2,048 characters once minified. That is STS's limit for session policies.
- `create-token` validates the policy with IAM Access Analyzer and refuses errors.
- If an instance's EBS volumes use a customer-managed KMS key, starting it also needs
  `kms:CreateGrant` with the condition `kms:GrantIsForAWSResource = true`, in both the ceiling
  and the token policy, and the key policy must delegate to IAM. Without it the instance stops
  again immediately.

### 2. Create the token

```bash
aws-gate-admin create-token \
  --owner alex \
  --policy policies/alex-ec2.json \
  --expires 90d \
  --modes proxy            # proxy (default) | vend | proxy,vend
  # --session-seconds 3600 # vend credential lifetime, 1800–3600 (default 3600)
```

The token is printed **once**; only its hash is stored. Send it over a private channel, along
with the gate URL and a link to [docs/client.md](docs/client.md). Keep policy files out of
version control (`policies/` is gitignored).

Choosing a mode:
- **`proxy`** is the default: nothing leaves AWS, and revocation takes effect on the next
  call. Good for fixed tasks like starting and stopping a machine.
- **`vend`** is for people who need real tooling (Terraform, SDKs, the AWS CLI v2) and are
  trusted to hold credentials for up to an hour at a time. Proxy users who hit a command the
  proxy can't run are pointed to vend.

### 3. Manage tokens

```bash
aws-gate-admin list                  # all tokens: id, owner, modes, status, expiry
aws-gate-admin show gk_xxxx          # details, including the stored policy
aws-gate-admin revoke gk_xxxx        # revoke one token
aws-gate-admin revoke-all            # emergency: revoke every token
```

`revoke` has two effects:
1. The token is refused at once on every gate endpoint.
2. The token's session id is added to the deny list on `aws-gate-exec`. Credentials already
   handed out stop working within seconds on new connections, as IAM propagates. A
   connection to an AWS service that was already open can keep being authorized for a few
   minutes (about 4 observed with EC2), so a long-running SDK client may get through a little
   longer.

Entries drop off the deny list once no session could still be alive (just over an hour).
Re-running `revoke` on a revoked token rebuilds the deny list, which is the retry if a revoke
was interrupted or two admins revoked at the same moment.

### Auditing

Every session's name is the token id, so CloudTrail shows what each token did:

```bash
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=Username,AttributeValue=gk_xxxxxxxxxxxxxxxxxxxx \
  --max-results 20
```

CloudTrail lookups are regional: add `--region` to see calls a token made in other regions.

`aws-gate-admin show` maps a token id back to its owner. The gate also logs one line per
request (token id, owner, service and command, outcome); it never logs secrets, credentials,
other arguments or output.

### Changing the ceiling

The ceiling is two Terraform variables: `ceiling_policy_statements` (your own statements;
default in `terraform/main/modules/gate/variables.tf`) and `ceiling_policy_arns` (existing
managed policies). To let tokens do more, set them in `terraform.tfvars` and re-apply. For a
broad ceiling close to AWS's power user:

```hcl
ceiling_policy_statements = []
ceiling_policy_arns       = ["arn:aws:iam::aws:policy/PowerUserAccess"]
```

The guardrails still apply on top of any ceiling. With a broad ceiling, that means token
holders **cannot**:

- **Pass a role to anything** (`iam:PassRole` is denied with the rest of IAM). No EC2 instance
  with an instance profile, no Lambda function, ECS task, Step Functions state machine,
  CodeBuild project, Batch job or SageMaker job that needs a role, and no CloudFormation stack
  that creates or passes roles. Allowing it would let them run code as other roles, beyond
  the token's reach.
- **Create service-linked roles.** The first use of a service whose service-linked role
  doesn't exist yet in the account (for example Auto Scaling, Elastic Load Balancing, RDS or
  ECS) fails until an administrator creates it once.
- **Read IAM.** `iam list-roles`, `get-role` and the like are denied, so tools that look up
  roles or policies (Terraform data sources, some console pages) fail.
- **Schedule KMS key deletion or disable keys**, including keys they create.
- **Use Identity Center or share resources out of the account** (`sso`, `identitystore`,
  `ram`).

What they **can** still do with a broad ceiling, and revocation does not undo: leave access
that doesn't carry the token's identity. For example an SSH key or SSM session on an instance
that has a role, a bucket, queue, topic or key policy that grants another account, secrets
they read, or an ECR login. Revocation stops the token, not what it left behind, so issue
broad tokens only to people you would trust with that access directly.

**Never grant actions that run code as another principal or that return credentials.** For
example: `ssm:SendCommand`, `ssm:StartSession`, `ec2-instance-connect:SendSSHPublicKey`,
`ec2:ModifyInstanceAttribute`, `lambda:UpdateFunctionCode`, `ecs:ExecuteCommand`,
`ecr:GetAuthorizationToken`, `redshift:GetClusterCredentials`. Whatever those yield doesn't
carry the token's identity, so revocation can't reach it. That's true even for proxy-only
tokens, because the proxy returns results.

## Security model and limits

**What protects what:**

| Layer | What it does |
|---|---|
| Token policy (session policy) | What this token may do, enforced by IAM |
| `aws-gate-ceiling` | The most any token can get |
| `aws-gate-guardrails` | Explicit denies no token can override: `iam:*`, `sts:*`, `organizations:*`, `account:*`, `cloudtrail:*`, `config:*`, `guardduty:*`, `securityhub:*`, `sso:*`, `sso-directory:*`, `identitystore:*`, `ram:*`; disabling or scheduling deletion of KMS keys; and everything on the gate's own resources (table, functions, image repo, logs, state) |
| `aws-gate-revocations` | Per-session denies for revoked tokens |
| Trust policy on `aws-gate-exec` | Only the gate can assume it, and only with a `gk_*` session name and source identity |
| Runner isolation | The AWS CLI runs in its own Lambda with a logs-only role, so an escape can't reach the gate's credentials |
| Runner lockdown | No `file://`/URL expansion, no hand-written commands, plugins, aliases or help rendering, no `--debug`/`--endpoint-url`/`--profile`, no streaming operations |

**Limits to know:**

- **Revocation covers token holders, not a compromise of the gate itself.** Anyone holding
  the gate role's credentials could assume the exec role under a fresh name. The response is
  `make tf-destroy-gate`, which replaces every role, both functions and the image repository
  while keeping the tokens table and the log groups, then `make tf-bootstrap-ecr image
  tf-apply`. Revoked tokens stay revoked; reissue any token you believe was exposed. The gate
  URL changes, so send the new one to token holders.
- **Session policies don't restrict resource-based policies** (such as bucket policies) that
  name the session's ARN directly as principal.
- **Vended credentials last 30–60 minutes** (AWS caps role chaining at one hour). SDKs and
  Terraform refresh them automatically through `aws-gate vend`, so long runs keep working
  until the token is revoked, or until up to ~25 minutes before it expires.
- **The proxy speaks the AWS CLI v1 command set**, which gets no new services after
  2027-07-15. It doesn't support hand-written commands (`s3 cp`, `s3 sync`, `ec2 wait`, …),
  streaming operations, `fileb://`, shorthand `@=file://`, or argument shortcuts other than
  EC2's; output is limited to roughly 3–5 MB and 25 seconds. Use vend for those.
- **`sts:*` is denied**, so `sts:DecodeAuthorizationMessage` isn't available. `iam:*` is
  denied, so Terraform `aws_iam_*` data sources fail in vend mode.
- **Never log tokens.** Keep them out of shell history and scripts; the client reads them from
  a file or an environment variable only.

## Deploying

The gate is deployed per AWS account with Terraform.

Prerequisites: Terraform ≥ 1.11, the AWS CLI, Docker with buildx, uv, Go (for
`make client`), and operator credentials in the target account that can manage IAM roles and
policies, Lambda, ECR, DynamoDB, CloudWatch Logs and S3. The account needs at least 100 unreserved Lambda
concurrency left after reserving `2 × reserved_concurrency`.

**Public Function URL.** The gate is reached through a Lambda Function URL with auth type
`NONE`; the bearer token is the authentication. That needs a resource policy granting
principal `*`. Some organizations block that with service control policies, or flag it if
they run AWS Security Hub (control Lambda.1). Before the first deploy, create a throwaway
Function URL in the target account with both permissions (`lambda:InvokeFunctionUrl`, and
`lambda:InvokeFunction` with `--invoked-via-function-url`) and `curl` it. If public Function
URLs aren't allowed, front the gate with an API Gateway REST API instead.

```bash
# 1. One-time per account: Terraform state bucket <prefix>-tfstate-<account id> (S3 native
#    locking). The bootstrap stack's own state stays local; the bucket only needs creating once.
make tf-bootstrap

# 2. Configure
cp terraform/main/terraform.tfvars.example terraform/main/terraform.tfvars
#    set the ceiling (ceiling_policy_statements, ceiling_policy_arns) and
#    reserved_concurrency as needed

# 3. First deploy: create the image repository, then build and push
make tf-init
make tf-bootstrap-ecr
make image                # content-tagged; skips the build if the tag is already in ECR

# 4. Deploy everything (both Lambdas pinned by image digest)
make tf-apply

# 5. Verify (operator credentials; uses real instances with --dry-run)
make client
make e2e E2E_INSTANCE_ID=<instance> [E2E_OTHER_INSTANCE_ID=<another instance>]
```

All targets take `PREFIX=` and `REGION=` (defaults `aws-gate`, `us-east-1`).

To ship new code, commit it, then run `make image && make tf-apply`. Commits that change only
Terraform or docs keep the same image tag and cause no Lambda update.

Terraform never manages the `aws-gate-revocations` inline policy, so applies never undo a
revocation. Don't add `inline_policy`, `managed_policy_arns`, or the `*_exclusive` IAM
resources to the exec role; a test enforces this.

## Development

```bash
uv sync --all-extras
make fmt lint test        # Python (two pytest sessions), Go and Terraform checks
make client               # build/aws-gate
```

Layout:

```
src/aws_gate/            shared token scheme and aws-gate-admin
lambda/aws_gate_lambda/  gate handler (/cli, /vend) and runner handler (locked-down AWS CLI)
client/                  aws-gate Go client
terraform/bootstrap/     state bucket
terraform/main/          data (tokens table) and gate (Lambdas, URL, roles, policies) modules
tests/                   gate, admin, runner, e2e
```

The runner tests run in their own pytest session (`pytest tests/runner`) because importing
the AWS CLI redirects `import botocore` for the whole process.

## License

MIT. See [LICENSE](LICENSE).
