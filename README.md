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
- [Contributing](#contributing)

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

See **[docs/admin.md](docs/admin.md)** for operator setup, writing a token's policy, choosing
a mode, revoking, auditing with CloudTrail and changing the ceiling. In short:

```bash
aws-gate-admin create-token --owner alex --policy policies/alex-ec2.json --expires 90d
aws-gate-admin revoke gk_xxxx
```

## Security model and limits

AWS IAM enforces every token: a session can do only what both the token's policy and the
ceiling allow, minus guardrails no token can override (all of IAM and STS, and the gate's own
resources, among others). Revoking a token stops it at the gate and denies its sessions in IAM.

See **[docs/security.md](docs/security.md)** for each protective layer and the limits to know
before issuing broad tokens.

## Deploying

The gate is deployed per AWS account with Terraform and `make`. See
**[docs/deploy.md](docs/deploy.md)** for prerequisites, the Function URL check and the steps.

## Contributing

See **[CONTRIBUTING.md](CONTRIBUTING.md)** for the development setup, checks and code layout.

## License

MIT. See [LICENSE](LICENSE).
