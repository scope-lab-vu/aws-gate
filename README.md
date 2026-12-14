<p align="center">
  <img src="docs/assets/banner.png" alt="aws-gate banner" width="640">
</p>

<p align="center">
  <em>Give someone narrowly scoped access to an AWS account without creating an IAM user or an
  Identity Center login for them.</em>
</p>

<p align="center">
  <a href="https://github.com/scope-lab-vu/aws-gate/releases/latest"><img src="https://img.shields.io/github/v/release/scope-lab-vu/aws-gate?color=blue" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-lightgrey" alt="License: MIT"></a>
  <a href="https://github.com/scope-lab-vu/aws-gate/actions/workflows/ci.yml"><img src="https://github.com/scope-lab-vu/aws-gate/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
</p>

---

An admin issues a **bearer token** that carries an **IAM policy**. The token holder uses it
in one of two ways:

- **Proxy**: type ordinary AWS CLI commands with `aws-gate` in place of `aws`. The command
  runs inside AWS, and no AWS credentials ever reach the token holder's machine.
- **Vend**: exchange the token for short-lived AWS credentials, which work with the real AWS
  CLI, SDKs and Terraform.

aws-gate doesn't check permissions itself: **AWS IAM enforces each token**, so a token's
policy behaves exactly like any other IAM policy, wildcards, conditions and explicit denies
included. Revoking a token cuts off both its proxy access and any credentials it was vended.

> [!TIP]
> For most tasks, **proxy** is simpler: there are no AWS credentials to set up, store or
> refresh, just `aws-gate` where you'd type `aws`. Use **vend** when you need a tool the proxy
> can't drive, such as Terraform, an SDK or the full AWS CLI.

## Contents

- [Using a token](#using-a-token)
- [Issuing tokens](#issuing-tokens)
- [Architecture](#architecture)
- [Security model and limits](#security-model-and-limits)
- [Deploying](#deploying)
- [Contributing](#contributing)

## Using a token

Install the client, then save the gate URL and token you were given:

```bash
curl -fsSL https://raw.githubusercontent.com/scope-lab-vu/aws-gate/main/install.sh | sh
aws-gate setup
```

**Proxy:** type AWS CLI commands with `aws-gate` in place of `aws`:

```bash
aws-gate ec2 start-instances --instance-ids i-0abc123def4567890
```

**Vend** (if your token allows it): add an AWS profile once, then use any AWS tool with it:

```bash
aws configure set credential_process "aws-gate vend" --profile gate
aws --profile gate s3 ls
```

See **[docs/client.md](docs/client.md)** for other install options, more examples and what
errors mean.

### Use with AI agents

aws-gate ships an [agent skill](https://agentskills.io) at [`skills/aws-gate/`](skills/aws-gate/)
so coding agents can run commands through the gate for you. Ask in plain language, for
example *"start my instance"* or *"which of my instances are running?"*

```bash
npx skills add scope-lab-vu/aws-gate
```

The installer finds your local agents; add `--agent claude-code codex --global` to choose.
To install by hand, copy `skills/aws-gate` into `~/.claude/skills/` (or another agent's
skills folder).

The skill can install the client, set it up and debug token or gate errors with you. It
keeps the token's secret out of the chat: setup reads it from your clipboard
or a file, and debugging shows only the token id. Without asking it runs only checks
(`aws-gate --version`, the saved URL and token id); AWS commands go through your agent's
approval prompt, and it confirms changes you didn't ask for by name.

## Issuing tokens

See **[docs/admin.md](docs/admin.md)** for operator setup, writing a token's policy, choosing
a mode, revoking, auditing with CloudTrail and changing the most any token can get. In short:

```bash
aws-gate-admin create-token --owner alex --policy policies/alex-ec2.json --expires 90d
aws-gate-admin revoke gk_xxxx
```

## Architecture

The gate is a Lambda function in the AWS account, reached over HTTPS. Behind it sit these
IAM pieces:

- **`aws-gate-exec`**, the role every token's requests run as. Its permissions are the
  **ceiling**: the most any token can get (plus token IAM, below, if turned on).
- **Guardrails**, explicit denies on that role that no token can override.
- **Revocations**, a deny list on that role that `aws-gate-admin` keeps up to date.
- Optionally, **token IAM**: an allow on that role for IAM roles, instance profiles and
  policies under a name prefix, and a **boundary** that caps every role a token creates
  there at the ceiling.

```mermaid
flowchart RL
    subgraph aws["AWS account"]
        subgraph gate["Lambda: aws-gate-gate"]
            url["Function URL<br/>(bearer-token auth)"]
        end
        sts["STS AssumeRole<br/>Policy = token policy<br/>SessionName = SourceIdentity = token id"]
        subgraph exec["IAM role: aws-gate-exec"]
            ceiling["aws-gate-ceiling<br/>(max any token can get)"]
            guard["aws-gate-guardrails<br/>(explicit denies)"]
            revs["aws-gate-revocations<br/>(inline deny, admin-managed)"]
            tokeniam["aws-gate-token-iam<br/>(optional: IAM under a name prefix)"]
        end
        ddb[("DynamoDB<br/>aws-gate-tokens")]
        runner["Lambda: aws-gate-runner<br/>(logs-only role, locked-down AWS CLI)"]
        services["AWS services"]
    end
    subgraph laptop["Token holder's machine"]
        cli["aws-gate (Go binary)"]
        awscli["AWS CLI / SDK / Terraform<br/>(vend mode)"]
    end
    subgraph admin["Admin's machine"]
        admincli["aws-gate-admin<br/>(operator credentials)"]
    end
    cli <-- "HTTPS + Bearer token<br/>(vend: temp creds back)" --> url
    gate -- "verify token" --> ddb
    gate -- "assume, narrowed" --> sts --> exec
    gate -- "proxy: args + narrowed creds" --> runner --> services
    awscli -- "narrowed creds<br/>(via credential_process)" --> services
    admincli -- "rebuild deny list" --> revs
    runner ~~~ guard
    runner ~~~ ceiling
    admincli -- "create / revoke tokens" --> ddb

    classDef client fill:#1f6feb,stroke:#0b3d91,color:#ffffff
    classDef lambda fill:#e8590c,stroke:#a33f06,color:#ffffff
    classDef data fill:#2f9e44,stroke:#1b5e28,color:#ffffff
    classDef iam fill:#c2255c,stroke:#7f1239,color:#ffffff
    classDef svc fill:#495057,stroke:#212529,color:#ffffff
    class cli,awscli,admincli client
    class url,runner lambda
    class ddb data
    class sts,ceiling,guard,revs,tokeniam iam
    class services svc
    style laptop fill:#1f6feb22,stroke:#1f6feb
    style admin fill:#1f6feb22,stroke:#1f6feb
    style aws fill:#ff990014,stroke:#ff9900
    style exec fill:#c2255c22,stroke:#c2255c
    style gate fill:#e8590c22,stroke:#e8590c
```

**How a request flows:**

1. The client sends the request with the token (`gk_…`) as a bearer token.
2. The gate checks the token in DynamoDB: secret hash, status, expiry, and whether the token
   allows this mode.
3. The gate assumes `aws-gate-exec` with the token's policy attached as an STS session
   policy. The resulting credentials can do only what **both** the ceiling and the token's
   policy allow, and they are named after the token id, so the deny list can target them.
4. **Proxy:** the gate passes the command line and those credentials to the **runner**, a
   second Lambda function that runs a locked-down AWS CLI v1 and returns its output.
   **Vend:** the gate returns the credentials to the caller.

Each function has its own IAM role, which keeps powers apart:

- **The gate** can only read the tokens table, assume `aws-gate-exec` and invoke the runner.
- **The runner** can only write its own logs. It runs the token holder's command line, so it
  holds nothing worth stealing.
- **`aws-gate-exec`** can be assumed only by the gate, and only with a token id as the session
  name, so every session can be traced to a token and revoked.

## Security model and limits

A token can do only what both its own policy and the ceiling allow. The guardrails then deny
a fixed set of actions to every token, including all of IAM except creating service-linked
roles, all of STS and anything touching the gate's own resources. An operator can let tokens
manage IAM roles under a name prefix, beyond the ceiling,
each capped by a permissions boundary
([details](docs/admin.md#letting-tokens-manage-iam-roles)). Revoking a token stops it at the
gate and blocks any credentials it was vended.

See **[docs/security.md](docs/security.md)** for each protective layer and the limits to know
before issuing broad tokens.

> [!IMPORTANT]
> Revocation stops the token, not what it left behind. Access that doesn't carry the token's
> identity (an SSH key on an instance, a bucket policy that grants another account, secrets
> it read) outlives it, so issue broad tokens only to people you'd trust with that access
> directly.

## Deploying

Each AWS account gets its own gate, deployed with Terraform and `make`. See
**[docs/deploy.md](docs/deploy.md)** for prerequisites, the Function URL check and the steps.

> [!NOTE]
> The gate is reached through a public Lambda Function URL, with the bearer token as the
> authentication. Some organizations block or flag public Function URLs; check yours before
> the first deploy.

## Contributing

See **[CONTRIBUTING.md](CONTRIBUTING.md)** for the development setup, checks and code layout.

## License

MIT. See [LICENSE](LICENSE).
