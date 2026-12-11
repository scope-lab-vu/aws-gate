# Contributing

Deploying a test stack is covered in [docs/deploy.md](docs/deploy.md).

```bash
uv sync --all-extras
make fmt lint test        # Python (two pytest sessions), Go and Terraform checks
make client               # build/aws-gate
```

Layout:

```
src/aws_gate/            shared token scheme and aws-gate-admin
src/aws_gate_lambda/     gate handler (/cli, /vend) and runner handler (locked-down AWS CLI)
cmd/aws-gate/            aws-gate Go client
install.sh               client installer (curl | sh)
skills/aws-gate/         agent skill for using a token
terraform/bootstrap/     state bucket
terraform/main/          data (tokens table) and gate (Lambdas, URL, roles, policies) modules
tests/                   gate, admin, runner, e2e
docs/                    client, admin, security and deploy guides
```

The runner tests run in their own pytest session (`pytest tests/runner`) because importing
the AWS CLI replaces `botocore` for the whole process.
