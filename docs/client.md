# Using an aws-gate token

You need two things from whoever issued your token: the token (`gk_….…`) and the gate URL.

> [!WARNING]
> Treat the token like a password. Don't paste it into chats, scripts or shell history.

## Install

On macOS, Linux or Windows (Git Bash):

```bash
curl -fsSL https://raw.githubusercontent.com/scope-lab-vu/aws-gate/main/install.sh | sh
```

It downloads the latest release for your platform, checks it against the release's
checksums, installs `aws-gate` to `~/.local/bin`, and adds that folder to your `PATH` if it
isn't already there. Open a new terminal afterwards, then check it with `aws-gate --version`.

<details>
<summary>Other install options</summary>

**Pin a version:**

```bash
curl -fsSL https://raw.githubusercontent.com/scope-lab-vu/aws-gate/main/install.sh | AWS_GATE_VERSION=v1.0.0 sh
```

**Choose the folder, or leave your shell config alone:**

```bash
curl -fsSL https://raw.githubusercontent.com/scope-lab-vu/aws-gate/main/install.sh | sh -s -- --prefix="$HOME/bin" --no-modify-path
```

**Manual download:** get the archive for your platform from the
[latest release](https://github.com/scope-lab-vu/aws-gate/releases/latest) (a `.zip` with
`aws-gate.exe` on Windows) and put the binary somewhere on your `PATH`. Download it with
`curl` rather than a browser to avoid the macOS warning about unsigned apps.

**With Go 1.26+:**

```bash
go install github.com/scope-lab-vu/aws-gate/cmd/aws-gate@latest
```

</details>

## Set up your token

```bash
aws-gate setup
```

It asks for the gate URL and the token (the token isn't shown as you type or paste it),
checks both with the gate, and saves them, readable only by you, in `~/.config/aws-gate/`
(`%USERPROFILE%\.config\aws-gate\` on Windows). Nothing is saved if the gate refuses them.

To set up without prompts, for example from a script, pass the URL and pipe the token in:

```bash
aws-gate setup --url https://<id>.lambda-url.us-east-1.on.aws/ < token.txt
```

The environment variables `AWS_GATE_URL` and `AWS_GATE_TOKEN` override the saved files.
There's no `--token` flag, so the token never ends up in shell history or `ps`.

## Proxy: AWS CLI commands through the gate

Type a normal AWS CLI command with `aws-gate` in place of `aws`. The command runs inside AWS,
and you see its usual output.

```bash
# See your instance
aws-gate ec2 describe-instances --instance-ids i-0abc123def4567890 \
  --query 'Reservations[].Instances[].State.Name' --output text

# Start it, then check on it
aws-gate ec2 start-instances --instance-ids i-0abc123def4567890
aws-gate ec2 describe-instances --instance-ids i-0abc123def4567890 \
  --query 'Reservations[].Instances[].State.Name' --output text

# Stop it when you're done
aws-gate ec2 stop-instances --instance-ids i-0abc123def4567890
```

> [!NOTE]
> Commands run in the gate's region unless you pass `--region`. Your local AWS profiles and
> `AWS_REGION` aren't used.

`--query`, `--output`, `--region`, pagination (`--max-items`, `--page-size`) and shorthand
syntax work as usual. `file://` arguments are read on your machine and sent as text.

What the proxy doesn't do:

- **High-level commands** that aren't direct API calls, such as `s3 cp`, `s3 sync`, `s3 ls` and `ec2 wait`. Use
  the API commands instead (`s3api list-objects-v2`, polling `describe-instances`), or vend.
- **Streaming operations** (S3 object upload and download, Lambda `invoke`, …), `fileb://`,
  and shorthand `@=file://`.
- **`--debug`, `--endpoint-url`, `--profile`** and the other connection options.
- **Shortcut options** the AWS CLI adds on top of the API, other than EC2's
  (`run-instances --count`, security-group `--protocol/--port/--cidr`): other commands take
  the API's own argument names.
- **`help`**: it prints a link to the
  [AWS CLI v1 reference](https://docs.aws.amazon.com/cli/v1/reference/) instead.
- **Big or slow results**: output is limited to roughly 3–5 MB and 25 seconds. Narrow the
  query with filters or `--max-items`.

The proxy runs the AWS CLI v1, which gets no new services after 2027-07-15. Binary arguments
are passed as plain text, not base64. When a command isn't available through the
proxy, `aws-gate` says so and points you to vend.

## Vend

> [!NOTE]
> Vend works only if your token was issued with `vend` mode.

Install the
[AWS CLI v2](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html)
and add a profile that gets its credentials from `aws-gate vend`:

```bash
aws configure set credential_process "aws-gate vend" --profile gate
aws configure set region us-east-1 --profile gate
```

That adds this to `~/.aws/config`:

```ini
[profile gate]
credential_process = aws-gate vend
region = us-east-1
```

Then use any AWS tool normally:

```bash
aws --profile gate s3 cp report.csv s3://my-bucket/
AWS_PROFILE=gate terraform plan
AWS_PROFILE=gate python my_script.py   # boto3 picks up the profile
```

The credentials last 30–60 minutes and refresh automatically, so long-running tools keep
working. They stop working within seconds if your token is revoked (a few minutes for a
connection a long-running tool already has open), and vend refuses once less than 30 minutes
remain on the token, so credentials stop refreshing then. The AWS CLI runs `aws-gate vend` for every
command, so each command is a new session in the account's audit log.

## Creating IAM roles

Some gates let tokens create IAM roles for their workloads (a Lambda function's role, an ECS
task role, an instance profile). Ask the issuer whether yours does; if so, they give you a
**path** (like `/aws-gate/teamx/`) and a **boundary ARN**. Then:

- Create every role, instance profile and managed policy under the path: `--path` in the
  AWS CLI, `path` in Terraform, `Path` in CloudFormation.
- Give every role the boundary: `--permissions-boundary <arn>`, `permissions_boundary` in
  Terraform, `PermissionsBoundary` in CloudFormation.
- Attach AWS managed policies or your own policies under the path; inline policies work too.

```bash
aws-gate iam create-role --role-name worker --path /aws-gate/teamx/ \
  --permissions-boundary arn:aws:iam::111122223333:policy/aws-gate-ceiling-teamx \
  --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
```

Tools:

- **Terraform:** set both on each resource, or a module's inputs (often `role_path` and
  `role_permissions_boundary`). A module that creates IAM without a path input fails; turn
  its role creation off and pass in a role you made.
- **CDK:** use `CliCredentialsStackSynthesizer` with a bucket you own (tokens can't assume
  the bootstrap roles or run `cdk bootstrap`), the boundary on every role through `cdk.json`
  context, `"@aws-cdk/core:permissionsBoundary": {"name": "aws-gate-ceiling-teamx"}`, and an
  aspect that sets the path on every IAM resource, for example:

  ```ts
  import { Aspects, CfnResource } from "aws-cdk-lib";
  import { IConstruct } from "constructs";

  const iamTypes = ["AWS::IAM::Role", "AWS::IAM::InstanceProfile", "AWS::IAM::ManagedPolicy"];
  Aspects.of(app).add({
    visit(node: IConstruct) {
      if (CfnResource.isCfnResource(node) && iamTypes.includes(node.cfnResourceType)) {
        node.addPropertyOverride("Path", "/aws-gate/teamx/");
      }
    },
  });
  ```
- **CloudFormation and CDK deploys** run on your own vended credentials, which last at most
  an hour. Don't give a stack a service role (`--role-arn`): anyone who can update the stack
  could use it.
- **EKS:** map roles with access entries; the `aws-auth` ConfigMap rejects role ARNs with a
  path.

An explicit deny on an IAM call usually means a missing path or boundary, or a name starting
with `aws-gate-`, which the gate reserves. Role names are unique in the account whatever their
path. Your roles can do no more than your token's ceiling, whatever policies you attach, and
can't assume other roles.

## What errors mean

| Error | Meaning |
|---|---|
| `AccessDenied` / `UnauthorizedOperation` | AWS refused the action: your token's policy doesn't allow it. Ask the issuer. |
| `aws-gate: this command isn't available through the proxy …` | See [what the proxy doesn't do](#proxy-aws-cli-commands-through-the-gate), or check the spelling. Use vend if your token allows it. |
| `GateUnauthorized` | Token missing, wrong, expired or revoked. |
| `GateBadRequest` | The command's input is too large (a big `file://` file: use vend), the request was malformed, or AWS rejected your token's policy. Otherwise tell the issuer, with the message. |
| `GateNotFound` | Wrong gate URL: run `aws-gate setup` again with the base URL (no extra path). |
| `GateForbiddenMode` | Your token doesn't allow this mode, e.g. `vend` on a proxy-only token. |
| `GateTokenExpiring` | Under 30 minutes left on the token; vend refuses. Ask for a new token. |
| `GateResponseTooLarge` | Output too big for the proxy. Narrow the query. |
| `GateTimeout` | The command took longer than 25 seconds. |
| `the gate is busy; retry shortly` | Too many requests at once. |
| `GateInternal` / `GateRunnerFailed` | Something went wrong in the gate. Tell the issuer. |
| `cannot reach the gate` | Network problem or wrong URL. |
| `gate returned HTTP 403` | The gate URL refused the request before the gate ran (account settings). Tell the issuer. |
| `… may still have run; check before retrying` | No answer within 60 seconds. Check the resource's state before repeating a change. |
| `fileb:// isn't supported …` | Binary file arguments need vend mode. |
