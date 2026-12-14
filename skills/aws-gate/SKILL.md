---
name: aws-gate
description: >-
  Runs AWS CLI commands through an aws-gate deployment, where access comes from a
  bearer token that carries an IAM policy instead of the user's own AWS credentials.
  Use when the user has an aws-gate token, mentions `aws-gate`, or asks to inspect or
  change AWS resources (for example start, stop or describe an EC2 instance) in an
  account they reach through aws-gate. Covers installing and setting up the client,
  proxy commands (`aws-gate <service> <operation>`), the vend profile for the real AWS
  CLI and SDKs, and debugging token and gate errors.
license: MIT
compatibility: Requires network access to the gate. Vend mode also needs the AWS CLI v2.
allowed-tools: >-
  Bash(aws-gate --version) Bash(aws-gate help) Bash(command -v aws-gate)
  Bash(cat ~/.config/aws-gate/url) Bash(cut -d. -f1 ~/.config/aws-gate/token)
  Bash(aws configure get credential_process --profile gate)
---

# aws-gate

aws-gate gives scoped access to an AWS account. The user holds a token
(`gk_<id>.<secret>`) and the gate's URL; AWS IAM enforces the token's policy on every
call. Two ways to use it:

- **Proxy:** `aws-gate <service> <operation> [options]` runs an AWS CLI v1 command
  inside AWS and prints its output.
- **Vend:** an AWS CLI profile (usually `gate`) whose credentials come from
  `aws-gate vend`, for tools the proxy can't drive.

## Handling the token

The part after the `.` is the secret. Keep it out of the conversation and out of
command lines where you can, without getting in the user's way:

- The **token id** (the `gk_…` part before the `.`) is not secret. Show it freely; it is
  what the issuer uses to look a token up.
- To see what's saved without the secret: `cut -d. -f1 ~/.config/aws-gate/token`.
- `aws-gate vend` prints live credentials. To debug vend, strip them:
  `aws-gate vend | jq 'del(.SecretAccessKey, .SessionToken)'`.

## Step 1: check the client

Run `aws-gate --version`.

| Output | Meaning and next step |
|---|---|
| command not found | Not installed. Offer to install it (below). |
| one line, `aws-gate <version>` | Installed but not set up. Help with setup (below). |
| a second line starting `aws-cli/` | Set up, and the gate accepted the token. Go to Step 2. |
| `aws-gate: …` error | See [Debugging](#debugging). |

**Install** (with the user's OK; it downloads a release binary to `~/.local/bin` and
may add that folder to `PATH` in their shell config):

```bash
curl -fsSL https://raw.githubusercontent.com/scope-lab-vu/aws-gate/main/install.sh | sh
```

A new shell may be needed before `aws-gate` is found; `~/.local/bin/aws-gate` works
meanwhile.

**Set up.** Setup checks the URL and token with the gate before saving them. Choose
by where the token is:

- **The user can type it themselves:** have them run `aws-gate setup` in their own
  terminal. It prompts for the URL and hides the token.
- **On the clipboard** (keeps it out of the chat): with the URL from the user, run
  `pbpaste | aws-gate setup --url <url>` (macOS; `wl-paste` or `xclip -o -selection
  clipboard` on Linux, `powershell.exe Get-Clipboard` in Git Bash).
- **In a file:** `aws-gate setup --url <url> < path/to/token.txt`, then offer to delete
  the file.

## Step 2: run commands

Use the AWS CLI v1 API command with `aws-gate` in place of `aws`. Prefer
`--output json` with `--query` to keep output small:

```bash
aws-gate ec2 describe-instances --instance-ids i-0abc123def4567890 \
  --query 'Reservations[].Instances[].State.Name' --output json
```

- Read-only calls (`describe-*`, `list-*`, `get-*`) need no confirmation.
- A change the user asked for by name ("start my instance") is already confirmed: run
  it. Confirm first only when the change is your own idea, is broader than the request,
  or deletes or terminates something.
- Commands run in the gate's region unless you pass `--region`. Local AWS profiles and
  `AWS_REGION` don't apply to proxy commands.
- `file://` arguments are read locally and sent as text.

The proxy can't run high-level AWS CLI commands (`s3 cp`, `s3 sync`, `s3 ls`,
`ec2 wait`), streaming operations, `fileb://`, `--debug`, `--endpoint-url` or
`--profile`. Use the API form (`s3api list-objects-v2`; poll `describe-instances` instead
of `ec2 wait`), or vend. Output is capped at a few MB and 25 seconds.

## Step 3 (when needed): vend

Check for a vend profile: `aws configure get credential_process --profile gate`. If it
prints `aws-gate vend`, run the real AWS CLI, an SDK or Terraform with `--profile gate`
(or `AWS_PROFILE=gate`). If not, offer to add it:

```bash
aws configure set credential_process "aws-gate vend" --profile gate
aws configure set region <the gate's region> --profile gate
```

Vend works only for tokens issued with vend mode; `GateForbiddenMode` means this one
wasn't.

## Creating IAM roles

Only on tokens whose ceiling allows it; the issuer gives the user a path (like
`/aws-gate/teamx/`) and a boundary ARN. Every role, instance profile and managed policy goes
under the path (`--path`, Terraform `path`, CloudFormation `Path`), and every role carries the
boundary (`--permissions-boundary <arn>`, `permissions_boundary`, `PermissionsBoundary`).
Roles may attach AWS managed policies or policies under the path, and take inline policies.
CDK needs `CliCredentialsStackSynthesizer`, the `@aws-cdk/core:permissionsBoundary` context
key and an aspect that sets `Path` on every IAM resource. Deploys run on vended credentials
(at most an hour); never give a stack a service role. On EKS, map roles with access entries,
not `aws-auth`. An explicit deny on an IAM call usually means a missing path or boundary, or
a reserved `aws-gate-` name; without a path from the issuer, IAM isn't available at all. The roles can do no more than the token's
ceiling and can't assume other roles. Details:
https://github.com/scope-lab-vu/aws-gate/blob/main/docs/client.md#creating-iam-roles

## Debugging

Work through what you can check yourself before sending the user to the token's issuer.

- **Which settings are in use.** `AWS_GATE_URL` and `AWS_GATE_TOKEN` override the files
  in `~/.config/aws-gate/`. Check with `[ -n "$AWS_GATE_TOKEN" ] && echo token env set`;
  a stale variable is a common cause of `GateUnauthorized` after a fresh setup.
- **URL:** `cat ~/.config/aws-gate/url`. It should be the base Function URL, https, no
  extra path.
- **Token id:** `cut -d. -f1 ~/.config/aws-gate/token`, to give the issuer.
- **File permissions:** the client warns if the token file is readable by others; fix
  with `chmod 600 ~/.config/aws-gate/token`.
- **Re-check end to end:** `aws-gate --version` (proxy), or the redacted `aws-gate vend`
  above (vend).

| Error | Likely cause and fix |
|---|---|
| `AccessDenied`, `UnauthorizedOperation` | The token's policy doesn't allow this action or resource. Check the instance id, region and action first; otherwise the issuer can widen the policy. Don't retry with other AWS credentials the user has: the limit is deliberate. |
| `this command isn't available through the proxy` | Use the API form of the command, or vend. |
| `GateUnauthorized` | Token wrong, expired or revoked, or a stale `AWS_GATE_TOKEN`. Re-run setup with the current token; if it still fails, give the issuer the token id. |
| `GateForbiddenMode` | The token doesn't allow this mode (for example vend on a proxy-only token). |
| `GateNotFound` | The URL has an extra path. Re-run setup with the base URL. |
| `cannot reach the gate` | Network problem or wrong host. Check the URL; try `curl -sS -o /dev/null -w '%{http_code}\n' -X POST <url>cli` with `<url>` ending in `/` (401: reachable; 404: extra path or doubled `/`). |
| `gate returned HTTP 403` | The account blocks the Function URL. Only the issuer can fix it. |
| `GateResponseTooLarge`, `GateTimeout` | Narrow the query (`--query`, filters, `--max-items`). |
| `the gate is busy; retry shortly` | Wait a few seconds and retry. |
| `may still have run; check before retrying` | Check the resource's state with a read-only call before repeating a change. |
| `GateTokenExpiring` | Under 30 minutes left; vend refuses. The user needs a new token. |
| `GateInternal`, `GateRunnerFailed`, `GateBadRequest` | Pass the message to the issuer, with the token id and the time. |

Full client guide: https://github.com/scope-lab-vu/aws-gate/blob/main/docs/client.md
