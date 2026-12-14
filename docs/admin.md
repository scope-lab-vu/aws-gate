# Issuing and managing tokens

Issuing needs operator credentials for the account with `dynamodb:PutItem`, `GetItem`,
`UpdateItem` and `Scan` on the tokens table, `iam:GetRole`, `iam:PutRolePolicy` and
`iam:DeleteRolePolicy` on the exec role, and `access-analyzer:ValidatePolicy`.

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

The policy is an ordinary IAM identity policy. It can only **narrow** the ceiling (see
[Changing the ceiling](#changing-the-ceiling)), so anything outside the ceiling is denied no
matter what the token says. The one addition, if turned on, is
[IAM under the token IAM prefix](#letting-tokens-manage-iam-roles).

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
aws-gate-admin list                  # all tokens: id, owner, modes, status, expiry
aws-gate-admin show gk_xxxx          # details, including the stored policy
aws-gate-admin revoke gk_xxxx        # revoke one token
aws-gate-admin revoke-all            # emergency: revoke every token
```

`revoke` has two effects:
1. The token is refused at once on every gate endpoint.
2. The token's session id is added to the deny list on `aws-gate-exec`. Credentials already
   handed out stop working within seconds on new connections, as IAM propagates.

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

## Changing the ceiling

See also the [security model](security.md) for what each layer protects.

The ceiling is two Terraform variables: `ceiling_policy_statements` (your own statements;
default in `terraform/main/modules/gate/variables.tf`) and `ceiling_policy_arns` (existing
managed policies). To let tokens do more, set them in `terraform.tfvars` and re-apply. For a
broad ceiling close to AWS's power user:

```hcl
ceiling_policy_statements = []
ceiling_policy_arns       = ["arn:aws:iam::aws:policy/PowerUserAccess"]
```

The exec role holds at most 10 managed policies (an IAM default): the guardrails, the
`ceiling_policy_statements` policy, `<prefix>-token-iam` when on, and the
`ceiling_policy_arns`.

The guardrails still apply on top of any ceiling. With a broad ceiling, that means token
holders **cannot**:

- **Pass a role to anything**, unless you turn on
  [token IAM](#letting-tokens-manage-iam-roles). No EC2 instance with an instance profile, no
  Lambda function, ECS task, Step Functions state machine, CodeBuild project, Batch job or
  SageMaker job that needs a role, and no CloudFormation stack that creates or passes roles.
  Allowing it would let them run code as other roles, beyond the token's reach.
- **Use IAM** beyond creating service-linked roles, except under the
  [token IAM prefix](#letting-tokens-manage-iam-roles) if you turn it on. Service-linked roles are allowed if the
  ceiling grants them, as `PowerUserAccess` does: the first use of Auto Scaling, Elastic Load
  Balancing, RDS or ECS creates one, and AWS fixes what it can do. Reading IAM
  (`iam list-roles`, `get-role` and the like) is denied, so tools that look up roles or
  policies (Terraform data sources, some console pages) fail, except for what's under the
  token IAM prefix.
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

## Letting tokens manage IAM roles

Workloads need roles: a Lambda function's role, an ECS task role, an instance profile. To let
tokens create them, set a name prefix in `terraform.tfvars` and re-apply:

```hcl
token_iam_prefix = "gated-"
```

Tokens may then manage roles, instance profiles and managed policies whose names start with
the prefix, at path `/`, read them, and pass those roles to services. Every such role must carry the
permissions boundary `<prefix>-boundary` (`aws-gate-boundary` by default), or AWS refuses to
create it or change its permissions or trust, and it can't be removed. The boundary is
generated from the ceiling and the guardrails, so a role a token makes can do no more than a
token could, even with `AdministratorAccess` attached. Everything else in IAM stays denied:
other roles, users, access keys, identity providers, and the gate's own roles and policies.

> [!CAUTION]
> **A token that can create, attach and pass roles under the prefix can act with the whole
> ceiling, and keep it after revocation.** Its own policy limits which names it touches, not
> what the roles it makes can do: a role with `AdministratorAccess` under the boundary has
> the full ceiling, a workload running as it can manage every prefixed role, and a trust
> policy naming an outside principal (even `"AWS": "*"`) keeps that access after the token is
> revoked. Grant IAM under the prefix only to people you would trust with the ceiling
> directly, and review existing tokens before turning it on: any token whose policy allows
> `iam:*` or `"Action": "*"` gets IAM under the prefix at the next apply. After revoking such a
> token, delete what it created: CloudTrail records each call with the token id as
> `sourceIdentity`.

**Choosing the prefix.** Pick one that no existing role, policy, instance profile or path
starts with, in any letter case (`aws iam list-roles`, `aws iam list-policies --scope Local`,
`aws iam list-instance-profiles`): a token could pass any existing role under it, and
rewrite any policy under it wherever it's attached. Terraform refuses prefixes that overlap
`aws`, `service-role` or the gate's own names, and ceiling policies under the prefix. Avoid
prefixes that overlap `cdk-` or `OrganizationAccountAccessRole` too: both name roles with
`AdministratorAccess`. If you already have
roles under the prefix, add the boundary to each once
(`aws iam put-role-permissions-boundary`) or recreate them.

**Issuing a token.** Send the prefix and the boundary ARN with the token
(`make tf-init`, then `terraform -chdir=terraform/main output -raw token_iam_boundary_arn`). A policy for one team,
whose roles start with `gated-teamx-`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "iam:*",
      "Resource": [
        "arn:aws:iam::111122223333:role/gated-teamx-*",
        "arn:aws:iam::111122223333:instance-profile/gated-teamx-*",
        "arn:aws:iam::111122223333:policy/gated-teamx-*"
      ]
    }
  ]
}
```

**Limits to know:**

- **The boundary is a copy.** It copies the documents of `ceiling_policy_arns` when you
  apply: re-apply after AWS or you change one of those policies. It must fit IAM's
  6,144-character limit: `PowerUserAccess` plus the guardrails fits, a ceiling the size of
  `ReadOnlyAccess` doesn't, and the apply says so.
- **Nothing in the account should grant by who the principal is** (`aws:PrincipalTag`,
  `aws:PrincipalArn` such as `role/gated-*`, `aws:userid`, `aws:SourceIdentity`): not the
  ceiling, resource policies, key policies or SCP exceptions. A role a token makes is a
  different principal, with a name and tags the token chooses, and a resource policy that
  grants it directly isn't limited by the boundary.
- **Only the gate should create things under the prefix.** IAM can't check the boundary when
  a role is passed, and can't see where a policy is attached. If your organization allows
  it, a service control policy closes both gaps for every principal in the account:

  ```json
  {
    "Version": "2012-10-17",
    "Statement": [
      {
        "Sid": "PrefixedRolesCarryTheBoundary",
        "Effect": "Deny",
        "Action": ["iam:CreateRole", "iam:PutRolePermissionsBoundary"],
        "Resource": "arn:aws:iam::111122223333:role/gated-*",
        "Condition": {
          "StringNotEquals": { "iam:PermissionsBoundary": "arn:aws:iam::111122223333:policy/aws-gate-boundary" }
        }
      },
      {
        "Sid": "PrefixedRolesKeepTheBoundary",
        "Effect": "Deny",
        "Action": "iam:DeleteRolePermissionsBoundary",
        "Resource": "arn:aws:iam::111122223333:role/gated-*"
      },
      {
        "Sid": "PrefixedPoliciesStayUnderThePrefix",
        "Effect": "Deny",
        "Action": ["iam:AttachRolePolicy", "iam:AttachUserPolicy", "iam:AttachGroupPolicy"],
        "NotResource": "arn:aws:iam::111122223333:role/gated-*",
        "Condition": { "ArnLike": { "iam:PolicyARN": "arn:aws:iam::111122223333:policy/gated-*" } }
      }
    ]
  }
  ```

- **Turning it off or destroying the gate.** IAM won't delete a policy that is still some
  role's boundary. Delete the prefixed roles (or remove their boundary) before setting
  `token_iam_prefix` back to `null`. `make tf-destroy-gate` replaces everything else but
  reports an error deleting the boundary while roles use it; that is expected, and the next
  `make tf-apply` updates it.
