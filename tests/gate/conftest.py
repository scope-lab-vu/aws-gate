"""Gate fixtures: in-process moto for DynamoDB and STS; the runner Lambda is a Stubber.

Env vars are set before the gate modules are imported, since they read them at import.
"""

import base64
import io
import json
import os
import time

os.environ.update(
    AWS_DEFAULT_REGION="us-east-1",
    AWS_ACCESS_KEY_ID="testing",
    AWS_SECRET_ACCESS_KEY="testing",
    AWS_SECURITY_TOKEN="testing",
    AWS_SESSION_TOKEN="testing",
    GATE_TABLE="aws-gate-tokens",
    GATE_EXEC_ROLE_PREFIX="arn:aws:iam::123456789012:role/aws-gate-exec-",
    GATE_RUNNER_FUNCTION="aws-gate-runner",
)

import boto3
import pytest
from botocore.response import StreamingBody
from botocore.stub import Stubber
from moto import mock_aws

from aws_gate import tokens
from aws_gate_lambda import app, cli, session

POLICY = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "ec2:DescribeInstances", "Resource": "*"}],
    }
)


@pytest.fixture(autouse=True)
def aws_mock():
    with mock_aws():
        boto3.client("dynamodb").create_table(
            TableName=os.environ["GATE_TABLE"],
            KeySchema=[{"AttributeName": "token_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "token_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        yield


@pytest.fixture()
def make_token():
    """Insert a token item; return the bearer token."""

    def _make(modes=("proxy",), expires_in=86400, status="active", session_seconds=3600, **extra):
        token_id, token, secret_hash = tokens.generate()
        session.TABLE.put_item(
            Item={
                "token_id": token_id,
                "owner": "alice",
                "secret_hash": secret_hash,
                "policy": POLICY,
                "ceiling": "teamx",
                "modes": list(modes),
                "session_seconds": session_seconds,
                "expires_at": int(time.time()) + expires_in,
                "status": status,
                "created_at": int(time.time()),
            }
            | extra
        )
        return token

    return _make


def request(path, token=None, body=None, method="POST", base64_body=False):
    """Call the gate handler with a Function URL payload v2 event; return (status, body)."""
    raw = json.dumps(body) if body is not None else ""
    event = {
        "rawPath": path,
        "requestContext": {"http": {"method": method}},
        "headers": {"authorization": f"Bearer {token}"} if token else {},
        "body": base64.b64encode(raw.encode()).decode() if base64_body else raw,
        "isBase64Encoded": base64_body,
    }
    response = app.handler(event)
    return response["statusCode"], json.loads(response["body"])


def runner_response(payload, function_error=None):
    data = json.dumps(payload).encode()
    response = {"StatusCode": 200, "Payload": StreamingBody(io.BytesIO(data), len(data))}
    if function_error:
        response["FunctionError"] = function_error
    return response


def runner_result(stdout="out\n", stderr="", exit_code=0, unsupported=False):
    return {"stdout": stdout, "stderr": stderr, "exit_code": exit_code, "unsupported": unsupported}


@pytest.fixture()
def runner():
    """Stub the gate's real Lambda client; yields (stubber, invocations)."""
    invocations = []

    def capture(params, **kwargs):
        invocations.append(json.loads(params["Payload"]))

    cli.LAMBDA.meta.events.register("before-parameter-build.lambda.Invoke", capture)
    try:
        with Stubber(cli.LAMBDA) as stubber:
            yield stubber, invocations
            stubber.assert_no_pending_responses()
    finally:
        cli.LAMBDA.meta.events.unregister("before-parameter-build.lambda.Invoke", capture)
