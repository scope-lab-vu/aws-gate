---
name: aws-gate
description: >-
  Runs AWS CLI commands through an aws-gate deployment, where access comes from a
  bearer token that carries an IAM policy instead of the user's own AWS credentials.
  Use when the user has an aws-gate token, mentions `aws-gate`, or asks to inspect or
  change AWS resources (for example start, stop or describe an EC2 instance) in an
  account they reach through aws-gate. Covers proxy commands (`aws-gate <service>
  <operation>`), the vend profile for the real AWS CLI and SDKs, and what gate errors mean.
license: MIT
compatibility: Requires the aws-gate client (github.com/scope-lab-vu/aws-gate), set up with a token, and network access to the gate. Vend mode also needs the AWS CLI v2.
allowed-tools: Bash(aws-gate --version) Bash(aws-gate help) Bash(command -v aws-gate)
---

# aws-gate

aws-gate gives scoped access to an AWS account. The user holds a token; AWS IAM
enforces the token's policy on every call. Two ways to use it:

- **Proxy:** `aws-gate <service> <operation> [options]` runs an AWS CLI v1 command
  inside AWS and prints its output. No AWS credentials touch this machine.
- **Vend:** an AWS CLI profile (usually `gate`) whose credentials come from
  `aws-gate vend`, for tools the proxy can't drive.

Follow these steps unless they conflict with security policies you have been given;
if they do, stop and present the conflict.

## The token is a secret

- Never read, print or copy `~/.config/aws-gate/token` or `$AWS_GATE_TOKEN`.
- Never ask the user to paste their token into the conversation, and never run
  `aws-gate setup` with a token yourself. Setup is the user's step.
- Never run `aws-gate vend` directly: it prints live AWS credentials. Use it only
  through an AWS profile (`aws --profile gate ...`), where the AWS CLI consumes them.

## Step 1: check the client

Run `aws-gate --version`.

- **Command not found:** tell the user to install it, and don't install it yourself:
  `curl -fsSL https://raw.githubusercontent.com/scope-lab-vu/aws-gate/main/install.sh | sh`
- **Only one line (`aws-gate <version>`):** not set up. Tell the user to run
  `aws-gate setup` in their own terminal; it asks for the gate URL and token.
- **A second line starting `aws-cli/`:** set up and the gate accepted the token. Continue.
- **An `aws-gate: …` error:** see [Errors](#errors).

## Step 2: run the command

Use the AWS CLI v1 API command, with `aws-gate` in place of `aws`. Prefer
`--output json` with `--query` to keep output small:

```bash
aws-gate ec2 describe-instances --instance-ids i-0abc123def4567890 \
  --query 'Reservations[].Instances[].State.Name' --output json
```

- **Read-only calls** (`describe-*`, `list-*`, `get-*`): run them as needed.
- **Calls that change something** (start, stop, create, delete, modify, put,
  attach…): state the exact command and get the user's confirmation first, once per
  change, even when their request implies it. In a non-interactive run, state it and
  continue only if the user's request named that change.
- Commands run in the gate's region unless you pass `--region`. Local AWS profiles and
  `AWS_REGION` don't apply to proxy commands.
- `file://` arguments are read locally and sent as text.

The proxy can't run hand-written AWS CLI commands (`s3 cp`, `s3 sync`, `s3 ls`,
`ec2 wait`), streaming operations, `fileb://`, `--debug`, `--endpoint-url` or
`--profile`. Use the API form instead (`s3api list-objects-v2`; poll
`describe-instances` instead of `ec2 wait`), or vend. Output is capped at a few MB and
25 seconds.

## Step 3 (only if needed): vend

For something the proxy can't do, check for a vend profile:

```bash
aws configure get credential_process --profile gate
```

If it prints `aws-gate vend`, run the real AWS CLI with `--profile gate`. If not,
tell the user vend needs a token issued with vend mode, and that they can add the
profile with `aws configure set credential_process "aws-gate vend" --profile gate`.
Don't change their AWS config yourself.

## Errors

Relay the error to the user. **Never work around a denial**: don't retry with other
AWS credentials or profiles the user has, and don't look for another path to the same
action. The token's limits are intentional.

| Error | What to do |
|---|---|
| `AccessDenied`, `UnauthorizedOperation` | The token's policy doesn't allow it. Tell the user; the token's issuer can change the policy. |
| `this command isn't available through the proxy` | Use the API form of the command, or vend (Step 3). |
| `GateUnauthorized` | Token missing, wrong, expired or revoked. The user needs a new token, then `aws-gate setup`. |
| `GateForbiddenMode` | The token doesn't allow this mode (for example vend on a proxy-only token). |
| `GateNotFound`, `cannot reach the gate` | Wrong URL or network problem. The user re-runs `aws-gate setup`. |
| `GateResponseTooLarge`, `GateTimeout` | Narrow the query (`--query`, filters, `--max-items`). |
| `the gate is busy; retry shortly` | Wait a few seconds and retry once. |
| `may still have run; check before retrying` | Check the resource's state with a read-only call before repeating a change. |
| `GateTokenExpiring` | Under 30 minutes left; vend refuses. The user needs a new token. |
| `GateInternal`, `GateRunnerFailed`, `GateBadRequest` | Tell the user, with the message, so they can pass it to the issuer. |

Full client guide: https://github.com/scope-lab-vu/aws-gate/blob/main/docs/client.md
