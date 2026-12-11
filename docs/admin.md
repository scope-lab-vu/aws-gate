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
