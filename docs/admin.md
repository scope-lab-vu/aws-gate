# Issuing and managing tokens

Issuing needs operator credentials for the account with `dynamodb:PutItem`, `GetItem`,
`UpdateItem` and `Scan` on the tokens table, `iam:ListRoles`, and
`iam:ListAttachedRolePolicies`, `iam:PutRolePolicy` and `iam:DeleteRolePolicy` on the exec
roles, and `access-analyzer:ValidatePolicy`.

```bash
uv tool install "git+https://github.com/scope-lab-vu/aws-gate.git"
export AWS_PROFILE=<operator-profile>
```

All admin commands take `--prefix` (default `aws-gate`) and `--region`. Resource names
derive from them.

> [!NOTE]
> `--region` defaults to your AWS config, not to the deploy default. Pass the same region you
> deployed with (`REGION=` for `make`, default `us-east-1`).

## 1. Write the token's policy

The policy is an ordinary IAM identity policy. It can only **narrow** its
[ceiling](#ceilings), so anything outside the ceiling is denied no matter what the token says.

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

> [!NOTE]
> If an instance's EBS volumes use a customer-managed KMS key, starting it also needs
> `kms:CreateGrant` with the condition `kms:GrantIsForAWSResource = true`, in both the ceiling
> and the token policy, and the key policy must delegate to IAM. Without it the instance stops
> again immediately.

## 2. Create the token

```bash
aws-gate-admin create-token \
  --owner alex \
  --policy policies/alex-ec2.json \
  --expires 90d \
  --modes proxy            # proxy (default) | vend | proxy,vend
  # --ceiling default      # which ceiling's exec role the token assumes (default: default)
  # --session-seconds 3600 # vend credential lifetime, 1800–3600 (default 3600)
```

> [!IMPORTANT]
> The token is printed **once**; only its hash is stored. Send it over a private channel, along
> with the gate URL ([how to get it](deploy.md)) and a link to [docs/client.md](client.md).

Keep policy files out of version control; they name people and resources.

Choosing a mode:
- **`proxy`** is the default: nothing leaves AWS, and revocation takes effect on the next
  call. Good for fixed tasks like starting and stopping a machine.
- **`vend`** is for people who need real tooling (Terraform, SDKs, the AWS CLI v2) and are
  trusted to hold credentials for up to an hour at a time. Proxy users who hit a command the
  proxy can't run are pointed to vend.

## 3. Manage tokens

```bash
aws-gate-admin list                  # all tokens: id, owner, ceiling, modes, status, expiry
aws-gate-admin show gk_xxxx          # details, including the stored policy
aws-gate-admin revoke gk_xxxx        # revoke one token
aws-gate-admin revoke-all            # emergency: revoke every token
```

`revoke` has two effects:
1. The token is refused at once on every gate endpoint.
2. The token's id is added to the deny list on every exec role (keyed on the session's source
   identity, which is always the token id). Credentials already handed out stop working
   within seconds on new connections, as IAM propagates.

> [!NOTE]
> A connection to an AWS service that was already open can keep being authorized for a few
> minutes after a revoke (typically under five), so a long-running SDK client may get
> through a little longer.

Entries drop off the deny list once no session could still be alive (just over an hour).
Re-running `revoke` on a revoked token rebuilds the deny list, which is the retry if a revoke
was interrupted or two admins revoked at the same moment.

## Auditing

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

## Ceilings

See also the [security model](security.md) for what each layer protects.

A ceiling is the most a token can do. Each ceiling is its own exec role,
`<prefix>-exec-<name>`, and each token names one with `--ceiling`. The Terraform variable
`ceilings` defines them; the default is one ceiling, `default`, that only starts, stops,
reboots and describes EC2 instances (see `terraform/main/modules/gate/variables.tf`). Set
it in `terraform.tfvars` and re-apply. For example, a broad ceiling close to AWS's power user
and a read-only one:

```hcl
ceilings = {
  default  = { policy_arns = ["arn:aws:iam::aws:policy/PowerUserAccess"] }
  readonly = { policy_arns = ["arn:aws:iam::aws:policy/ReadOnlyAccess"] }
}
```

A ceiling is `policy_arns` (existing managed policies), `policy_json` (a policy document as
a string; `terraform.tfvars` allows no function calls, so write it as a heredoc) or both. Its
exec role also holds the guardrails, and at most 10 managed policies in all (an IAM default).
`terraform output ceilings` lists the exec roles. Tokens issued before ceilings existed use
`default`. Revoke a ceiling's tokens before removing it: they fail at the gate afterwards.

The guardrails apply on top of any ceiling. With a broad ceiling, that means token holders
**cannot**:

- **Pass a role to anything**, unless the ceiling is an [IAM ceiling](#iam-ceilings). No EC2
  instance with an instance profile, no Lambda function, ECS task, Step Functions state
  machine, CodeBuild project, Batch job or SageMaker job that needs a role, and no
  CloudFormation stack that creates or passes roles. Allowing it would let them run code as
  other roles, beyond the token's reach.
- **Use IAM** beyond creating service-linked roles, except under an IAM ceiling's path.
  Service-linked roles are allowed if the ceiling grants them, as `PowerUserAccess` does: the
  first use of Auto Scaling, Elastic Load Balancing, RDS or ECS creates one, and AWS fixes
  what it can do. Reading IAM (`iam list-roles`, `get-role` and the like) is denied, so tools
  that look up roles or policies (Terraform data sources, some console pages) fail.
- **Schedule KMS key deletion or disable keys**, including keys they create.
- **Use Identity Center or share resources out of the account** (`sso`, `identitystore`,
  `ram`).

> [!WARNING]
> What they **can** still do with a broad ceiling, and revocation does not undo: leave access
> that doesn't carry the token's identity. For example an SSH key or SSM session on an
> instance that has a role, a bucket, queue, topic or key policy that grants another account,
> secrets they read, or an ECR login. Revocation stops the token, not what it left behind, so
> issue broad tokens only to people you would trust with that access directly.

> [!CAUTION]
> **Never grant actions that run code as another principal or that return credentials.** For
> example: `ssm:SendCommand`, `ssm:StartSession`, `ec2-instance-connect:SendSSHPublicKey`,
> `ec2:ModifyInstanceAttribute`, `lambda:UpdateFunctionCode`, `ecs:ExecuteCommand`,
> `ecr:GetAuthorizationToken`, `redshift:GetClusterCredentials`. Whatever those yield doesn't
> carry the token's identity, so revocation can't reach it. That's true even for proxy-only
> tokens, because the proxy returns results.

**Ceilings cap power; they don't isolate the people on them.** Two ceilings that can both
write the same resources (a Lambda function's code, an instance through SSM, an ECS task, a
bucket a workload reads) let a holder of one act as the other's workloads, including an IAM
ceiling's roles. Keep such ceilings to disjoint resources, or put teams in separate accounts.

## IAM ceilings

Workloads need roles: a Lambda function's role, an ECS task role, an instance profile. Mark a
ceiling `iam = true` to let its tokens create them:

```hcl
ceilings = {
  default = { policy_arns = ["arn:aws:iam::aws:policy/ReadOnlyAccess"] }
  teamx   = { policy_arns = ["arn:aws:iam::aws:policy/PowerUserAccess"], iam = true }
}
```

Tokens on `teamx` may then manage roles, instance profiles and managed policies under the
path `/<prefix>/teamx/` (`/aws-gate/teamx/` by default), and pass those roles to services.
The path is part of each resource's ARN and can't change after creation, so it says which
ceiling owns what. Terraform generates one policy, `<prefix>-ceiling-teamx`, that is both
the exec role's only policy and the permissions boundary every role under the path must
carry: AWS refuses to create such a role without it, and it can't be removed. So a role a
token makes, and any role that role makes, can do no more than the token's ceiling, even with
`AdministratorAccess` attached. Roles may attach AWS managed policies and policies under
their own path. Everything else in IAM stays denied, including names starting with
`<prefix>-` under the path.

> [!CAUTION]
> **A token that can create, attach and pass roles on an IAM ceiling can act with the whole
> ceiling, and keep it after revocation.** Its own policy can narrow the names it touches,
> not what its roles can do: a role with `AdministratorAccess` has the full ceiling, and a
> trust policy naming an outside account keeps that access after the token is revoked. Put
> on an IAM ceiling only people you would trust with that ceiling directly, and give teams
> that mustn't reach each other separate IAM ceilings with disjoint resources. CloudTrail
> records every call with the token id as `sourceIdentity`.

**Issuing a token.** `create-token --ceiling teamx` prints the path and the boundary ARN to
send with the token (also in `terraform output ceilings`).

**Limits to know:**

- **The ceiling policy is a copy.** It copies the documents of `policy_arns` when you apply:
  re-apply after AWS or you change one of those policies. It must fit IAM's 6,144-character
  limit: `PowerUserAccess` plus the IAM rules and guardrails fits, a ceiling the size of
  `ReadOnlyAccess` doesn't, and the apply says so.
- **Nothing in the account should grant by who the principal is** (`aws:PrincipalArn` such as
  `role/aws-gate/*`, `aws:PrincipalTag`, `aws:userid`): not the ceiling, resource policies,
  key policies or SCP exceptions. A resource policy that names a role session
  (`assumed-role/...`) directly isn't limited by its boundary.
- **Names are unique across paths.** A holder can take a role name someone else needs later
  (an operator role, another ceiling's). The gate's own `<prefix>-` names are reserved.
- **Taking back what a token built.** Revoking a token leaves its roles (and anything else it
  made, such as a public function URL), and a role that trusts an outside account still
  works. To clean up an IAM ceiling: set the ceiling to deny everything and apply, which caps
  every role under its path at once:

  ```hcl
  teamx = {
    iam         = true
    policy_json = <<-EOT
      {"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
    EOT
  }
  ```

  then delete the roles, instance profiles and policies under the path
  (`aws iam list-roles --path-prefix /aws-gate/teamx/` and the like); then restore the
  ceiling. Deleting roles one by one first races with a role that recreates others.
- **Removing an IAM ceiling** (or setting `iam` back to false): IAM won't delete a policy that
  is still some role's boundary, so delete the roles under the path first.
  `make tf-destroy-gate` replaces everything else but reports an error deleting the ceiling
  policy while roles use it; that is expected, and the next `make tf-apply` updates it.
