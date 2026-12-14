"""Admin CLI fixtures: in-process moto for DynamoDB and IAM; Access Analyzer is a Stubber
(moto has no backend for it)."""

import json
import os

os.environ.update(
    AWS_DEFAULT_REGION="us-east-1",
    AWS_ACCESS_KEY_ID="testing",
    AWS_SECRET_ACCESS_KEY="testing",
    AWS_SECURITY_TOKEN="testing",
    AWS_SESSION_TOKEN="testing",
)

import boto3
import pytest
from botocore.stub import ANY, Stubber
from moto import mock_aws

from aws_gate import admin

PREFIX = "test"
POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "ec2:StartInstances", "Resource": "*"}],
}


@pytest.fixture(autouse=True)
def aws_mock():
    with mock_aws():
        yield


@pytest.fixture()
def table():
    return boto3.resource("dynamodb").create_table(
        TableName=f"{PREFIX}-tokens",
        KeySchema=[{"AttributeName": "token_id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "token_id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )


@pytest.fixture(autouse=True)
def iam():
    """Exec roles as Terraform makes them: "default" with the shared guardrails, "teamx" an IAM
    ceiling holding only its own policy. Plus roles rebuild must leave alone."""
    client = boto3.client("iam")

    def role(name, *policies, path="/"):
        client.create_role(RoleName=name, Path=path, AssumeRolePolicyDocument="{}")
        for policy in policies:
            arn = client.create_policy(PolicyName=policy, PolicyDocument=json.dumps(POLICY))
            client.attach_role_policy(RoleName=name, PolicyArn=arn["Policy"]["Arn"])

    role(f"{PREFIX}-exec-default", f"{PREFIX}-guardrails", f"{PREFIX}-policy-default")
    role(f"{PREFIX}-exec-teamx", f"{PREFIX}-ceiling-teamx")
    role("unrelated")
    role(f"{PREFIX}-exec-pathed", path=f"/{PREFIX}/teamx/")
    return client


@pytest.fixture()
def analyzer(monkeypatch):
    """A real Access Analyzer client behind a Stubber; queue findings with ``add(findings)``."""
    client = boto3.client("accessanalyzer")
    monkeypatch.setattr(admin, "analyzer_client", lambda region: client)
    with Stubber(client) as stubber:

        def add(findings=()):
            stubber.add_response(
                "validate_policy",
                {"findings": list(findings)},
                {"policyDocument": ANY, "policyType": "IDENTITY_POLICY"},
            )

        yield add


@pytest.fixture()
def policy_file(tmp_path):
    def write(document=POLICY):
        path = tmp_path / "policy.json"
        path.write_text(json.dumps(document, indent=2))
        return str(path)

    return write


@pytest.fixture()
def run_cli(capsys):
    """Run aws-gate-admin with ``--prefix test``; return (stdout, stderr, exit_code)."""

    def run(*args):
        code = 0
        try:
            admin.main(["--prefix", PREFIX, "--region", "us-east-1", *args])
        except SystemExit as e:
            code = e.code
        out = capsys.readouterr()
        return out.out, out.err, code

    return run
