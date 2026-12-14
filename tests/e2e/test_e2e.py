"""End-to-end checks against a deployed gate. Skipped unless E2E=1.

Environment:
  AWS_GATE_URL            the gate's Function URL (no trailing slash)
  AWS_GATE_REGION         region of the stack (default us-east-1)
  AWS_GATE_PREFIX         resource prefix (default aws-gate)
  E2E_INSTANCE_ID         an instance the scoped test token may act on
  E2E_OTHER_INSTANCE_ID   optional: a real second instance it may not
  E2E_TOKEN_IAM_PREFIX    the stack's token_iam_prefix; the IAM prefix test skips without it
  AWS_GATE_CLIENT         the built Go client (default build/aws-gate)

Operator credentials must be configured. Changes are limited to the gate's own table and
revocation policy, plus, for the IAM prefix test, roles and an instance profile under the
prefix that it deletes again (it also needs iam:SimulatePrincipalPolicy); teardown revokes
every test token and rebuilds. Mutating EC2 calls use
--dry-run: DryRunOperation means allowed, UnauthorizedOperation means denied.
"""

import contextlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(os.getenv("E2E") != "1", reason="E2E=1 not set")

URL = os.getenv("AWS_GATE_URL", "").rstrip("/")
REGION = os.getenv("AWS_GATE_REGION", "us-east-1")
PREFIX = os.getenv("AWS_GATE_PREFIX", "aws-gate")
INSTANCE = os.getenv("E2E_INSTANCE_ID", "")
OTHER_INSTANCE = os.getenv("E2E_OTHER_INSTANCE_ID", "")
TOKEN_IAM_PREFIX = os.getenv("E2E_TOKEN_IAM_PREFIX", "")
CLIENT = os.getenv("AWS_GATE_CLIENT", str(Path(__file__).parents[2] / "build" / "aws-gate"))


@pytest.fixture(scope="module")
def aws():
    import boto3

    session = boto3.Session(region_name=REGION)
    account = session.client("sts").get_caller_identity()["Account"]
    return session, account


def instance_arn(account, instance_id):
    return f"arn:aws:ec2:{REGION}:{account}:instance/{instance_id}"


def policy(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def admin(*args):
    return subprocess.run(
        [sys.executable, "-m", "aws_gate.admin", "--prefix", PREFIX, "--region", REGION, *args],
        capture_output=True,
        text=True,
    )


@pytest.fixture(scope="module")
def issue(tmp_path_factory):
    """``issue(policy_doc, modes)`` creates an e2e token; teardown revokes them all."""
    issued = []

    def _issue(document, modes="proxy"):
        path = tmp_path_factory.mktemp("policy") / "policy.json"
        path.write_text(json.dumps(document))
        r = admin(
            "create-token",
            "--owner",
            "e2e",
            "--policy",
            str(path),
            "--expires",
            "2h",
            "--modes",
            modes,
        )
        assert r.returncode == 0, r.stderr
        token = r.stdout.strip()
        issued.append(token.split(".")[0])
        return token

    yield _issue
    for token_id in issued:
        admin("revoke", token_id)


def gate(path, token, body=None):
    request = urllib.request.Request(
        URL + path,
        data=json.dumps(body or {}).encode(),
        headers={"authorization": f"Bearer {token}", "content-type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def cli(token, *args):
    return gate("/cli", token, {"args": list(args)})


def go_client(token, *args):
    env = os.environ | {"AWS_GATE_TOKEN": token, "AWS_GATE_URL": URL}
    return subprocess.run([CLIENT, *args], capture_output=True, text=True, env=env)


def test_scoped_token_via_go_client(aws, issue):
    _, account = aws
    token = issue(
        policy(
            {
                "Effect": "Allow",
                "Action": "ec2:StartInstances",
                "Resource": instance_arn(account, INSTANCE),
            }
        )
    )
    allowed = go_client(token, "ec2", "start-instances", "--instance-ids", INSTANCE, "--dry-run")
    assert "DryRunOperation" in allowed.stderr, allowed.stderr
    # Same instance, action the token doesn't grant.
    denied = go_client(token, "ec2", "stop-instances", "--instance-ids", INSTANCE, "--dry-run")
    assert "UnauthorizedOperation" in denied.stderr, denied.stderr
    if OTHER_INSTANCE:  # granted action, instance the token doesn't name
        denied = go_client(
            token, "ec2", "start-instances", "--instance-ids", OTHER_INSTANCE, "--dry-run"
        )
        assert "UnauthorizedOperation" in denied.stderr, denied.stderr


def ok(token, *args):
    status, body = cli(token, *args)
    assert status == 200 and body["exit_code"] == 0, (args, body)


def denied(token, *args):
    status, body = cli(token, *args)
    assert status == 200 and body["exit_code"] != 0, (args, body)
    assert "explicit deny" in body["stderr"], (args, body["stderr"])


def test_allow_all_token_stays_inside_ceiling_and_guardrails(aws, issue):
    """Works with any ceiling, including PowerUserAccess: IAM outside the token IAM prefix
    and all of STS are always out of reach."""
    session, _ = aws
    token = issue(policy({"Effect": "Allow", "Action": "*", "Resource": "*"}))
    user = "aws-gate-e2e-denied"
    try:
        denied(token, "iam", "create-user", "--user-name", user)
        denied(token, "iam", "list-roles")  # account-level IAM (resource *)
        denied(token, "sts", "assume-role", "--role-arn", "arn:aws:iam::123456789012:role/x",
               "--role-session-name", "e2e-check")  # fmt: skip
    finally:  # should the deny ever regress
        iam = session.client("iam")
        with contextlib.suppress(iam.exceptions.NoSuchEntityException):
            iam.delete_user(UserName=user)


def test_guardrails_deny_own_resources(issue):
    """An allow-everything token hits an explicit deny (the guardrails), not just the ceiling's
    implicit one, on the gate's own resources. Uses the gate itself, so the operator needs no
    iam:SimulatePrincipalPolicy."""
    token = issue(policy({"Effect": "Allow", "Action": "*", "Resource": "*"}))
    for args in (
        ["dynamodb", "describe-table", "--table-name", f"{PREFIX}-tokens"],
        ["lambda", "get-function", "--function-name", f"{PREFIX}-gate"],
        ["lambda", "get-function", "--function-name", f"{PREFIX}-runner"],
        ["ecr", "describe-repositories", "--repository-names", PREFIX],
    ):
        denied(token, "--region", REGION, *args)


@pytest.mark.skipif(not TOKEN_IAM_PREFIX, reason="E2E_TOKEN_IAM_PREFIX not set")
def test_token_iam_prefix(aws, issue):
    """Under the prefix a token manages roles only with the boundary, and a role it makes
    can do no more than the exec role, even with AdministratorAccess attached."""
    session, account = aws
    iam = session.client("iam")
    arn = f"arn:aws:iam::{account}"
    boundary = f"{arn}:policy/{PREFIX}-boundary"
    exec_role = f"{PREFIX}-exec"
    trust = json.dumps(
        policy(
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        )
    )
    # A valid permissions document, so a deny is never mistaken for a malformed one.
    permissions = json.dumps(
        policy({"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"})
    )
    token = issue(policy({"Effect": "Allow", "Action": "*", "Resource": "*"}))
    run = f"{TOKEN_IAM_PREFIX}e2e-{token[3:15]}"  # unique per run
    role, unbounded, profile, outside = f"{run}-role", f"{run}-unbounded", f"{run}-ip", f"x{run}"
    create = ["iam", "create-role", "--assume-role-policy-document", trust, "--role-name"]
    bounded = ["--permissions-boundary", boundary]
    try:
        denied(token, *create, role)  # no boundary
        denied(token, *create, outside, *bounded)  # outside the prefix
        denied(token, *create, outside, *bounded, "--path", f"/{run}/")  # prefix as a path
        ok(token, *create, role, *bounded)
        ok(token, "iam", "attach-role-policy", "--role-name", role, "--policy-arn",
           "arn:aws:iam::aws:policy/AdministratorAccess")  # fmt: skip
        denied(token, "iam", "delete-role-permissions-boundary", "--role-name", role)
        denied(token, "iam", "put-role-permissions-boundary", "--role-name", role,
               "--permissions-boundary", "arn:aws:iam::aws:policy/AdministratorAccess")  # fmt: skip

        # A prefixed role made outside the gate, without the boundary, stays untouchable.
        iam.create_role(RoleName=unbounded, AssumeRolePolicyDocument=trust)
        denied(token, "iam", "update-assume-role-policy", "--role-name", unbounded,
               "--policy-document", trust)  # fmt: skip
        # The gate's own IAM stays out of reach.
        denied(token, "iam", "put-role-policy", "--role-name", exec_role, "--policy-name", "x",
               "--policy-document", permissions)  # fmt: skip
        for name in ("guardrails", "boundary"):
            gate_policy = f"{arn}:policy/{PREFIX}-{name}"
            denied(token, "iam", "create-policy-version", "--policy-arn", gate_policy,
                   "--policy-document", permissions)  # fmt: skip
        # PassRole scope: an outside role can't go into a prefixed instance profile.
        ok(token, "iam", "create-instance-profile", "--instance-profile-name", profile)
        denied(token, "iam", "add-role-to-instance-profile", "--instance-profile-name", profile,
               "--role-name", exec_role)  # fmt: skip

        # The boundary caps the role at the exec role: once AdministratorAccess has
        # propagated, it may do what exec may (here, the ceiling) and nothing exec may not.
        # Decisions are compared as strings: a boundary missing the guardrails would give the
        # role implicitDeny where exec gets explicitDeny.
        def decision(name, action, resource):
            return iam.simulate_principal_policy(
                PolicySourceArn=f"{arn}:role/{name}", ActionNames=[action], ResourceArns=[resource]
            )["EvaluationResults"][0]["EvalDecision"]

        deadline = time.monotonic() + 60
        while decision(role, "iam:GetRole", f"{arn}:role/{role}") != "allowed":
            assert time.monotonic() < deadline, "the role never got AdministratorAccess"
            time.sleep(5)
        cases = (
            ("ec2:DescribeInstances", "*"),  # granted by the default ceiling
            ("s3:ListAllMyBuckets", "*"),
            ("lambda:ListFunctions", "*"),
            ("dynamodb:PutItem", f"arn:aws:dynamodb:{REGION}:{account}:table/{PREFIX}-tokens"),
            ("iam:CreateUser", f"{arn}:user/{run}"),
            ("sts:AssumeRole", f"{arn}:role/{exec_role}"),
        )
        expected = [decision(exec_role, action, resource) for action, resource in cases]
        assert "allowed" in expected, "the ceiling grants none of the compared actions"
        for (action, resource), want in zip(cases, expected, strict=True):
            assert decision(role, action, resource) == want, action
    finally:
        cleanup(iam, [role, unbounded, outside], profile)


def cleanup(iam, roles, profile):
    """Delete what the IAM prefix test may have made, ignoring what isn't there."""
    missing = iam.exceptions.NoSuchEntityException
    with contextlib.suppress(missing):  # also removes exec, should the PassRole deny regress
        for r in iam.get_instance_profile(InstanceProfileName=profile)["InstanceProfile"]["Roles"]:
            iam.remove_role_from_instance_profile(
                InstanceProfileName=profile, RoleName=r["RoleName"]
            )
        iam.delete_instance_profile(InstanceProfileName=profile)
    for name in roles:
        with contextlib.suppress(missing):
            for p in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
                iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"])
            iam.delete_role(RoleName=name)


def test_malformed_policy_item_is_bad_request(aws):
    from aws_gate import tokens

    session, _ = aws
    table = session.resource("dynamodb").Table(f"{PREFIX}-tokens")
    token_id, token, secret_hash = tokens.generate()
    now = int(time.time())
    table.put_item(
        Item={
            "token_id": token_id,
            "owner": "e2e",
            "secret_hash": secret_hash,
            # No Resource: STS rejects it as MalformedPolicyDocument.
            "policy": json.dumps(policy({"Effect": "Allow", "Action": "ec2:DescribeInstances"})),
            "modes": ["proxy"],
            "session_seconds": 3600,
            "expires_at": now + 7200,
            "status": "active",
            "created_at": now,
        }
    )
    try:
        status, body = cli(token, "ec2", "describe-instances")
        assert status == 400 and body["error"] == "GateBadRequest" and body["message"]
    finally:
        admin("revoke", token_id)


@pytest.mark.parametrize(
    ("modes", "hint"), [("proxy", "Ask your token's issuer"), ("proxy,vend", "aws --profile gate")]
)
def test_unsupported_command_hint(issue, modes, hint):
    describe = {"Effect": "Allow", "Action": "ec2:DescribeInstances", "Resource": "*"}
    status, body = cli(issue(policy(describe), modes), "s3", "ls")
    assert status == 200 and body["exit_code"] == 2 and hint in body["stderr"]


def test_vend_then_revoke(aws, issue):
    import boto3
    from botocore.exceptions import ClientError

    _, account = aws
    statement = {
        "Effect": "Allow",
        "Action": "ec2:StartInstances",
        "Resource": instance_arn(account, INSTANCE),
    }
    token = issue(policy(statement), "proxy,vend")
    status, creds = gate("/vend", token)
    assert status == 200 and creds["Version"] == 1

    def dry_run_code():
        # A new client (so a new connection) each time: EC2 keeps authorizing a connection
        # opened before the revoke for a few minutes (~4 observed), so a reused client would
        # measure that cache, not the deny policy.
        ec2 = boto3.client(
            "ec2",
            region_name=REGION,
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )
        try:
            ec2.start_instances(InstanceIds=[INSTANCE], DryRun=True)
        except ClientError as e:
            return e.response["Error"]["Code"]

    assert dry_run_code() == "DryRunOperation"
    assert admin("revoke", token.split(".")[0]).returncode == 0
    deadline = time.monotonic() + 120
    while (code := dry_run_code()) != "UnauthorizedOperation":
        assert code == "DryRunOperation", f"unexpected result while polling: {code}"
        assert time.monotonic() < deadline, "vended creds still work two minutes after revoke"
        time.sleep(5)
    assert gate("/vend", token)[0] == 401
    assert cli(token, "ec2", "describe-instances")[0] == 401


def test_operator_cannot_assume_exec(aws):
    from botocore.exceptions import ClientError

    session, account = aws
    with pytest.raises(ClientError) as e:
        session.client("sts").assume_role(
            RoleArn=f"arn:aws:iam::{account}:role/{PREFIX}-exec", RoleSessionName="gk_operator"
        )
    assert e.value.response["Error"]["Code"] == "AccessDenied"


def test_exec_trust_policy(aws):
    session, _ = aws
    trust = session.client("iam").get_role(RoleName=f"{PREFIX}-exec")["Role"]
    statements = trust["AssumeRolePolicyDocument"]["Statement"]
    by_action = {s["Action"]: s["Condition"]["StringLike"] for s in statements}
    assert set(by_action) == {"sts:AssumeRole", "sts:SetSourceIdentity"}
    assume = by_action["sts:AssumeRole"]
    assert assume["sts:RoleSessionName"] == "gk_*" and assume["sts:SourceIdentity"] == "gk_*"
    assert by_action["sts:SetSourceIdentity"] == {"sts:SourceIdentity": "gk_*"}


def test_function_url_permissions(aws):
    session, _ = aws
    doc = json.loads(session.client("lambda").get_policy(FunctionName=f"{PREFIX}-gate")["Policy"])
    by_action = {s["Action"]: s for s in doc["Statement"]}
    assert by_action["lambda:InvokeFunctionUrl"]["Principal"] == "*"
    invoke = by_action["lambda:InvokeFunction"]
    assert "lambda:InvokedViaFunctionUrl" in json.dumps(invoke.get("Condition", {}))


def test_latency(issue):
    describe = {"Effect": "Allow", "Action": "ec2:DescribeInstances", "Resource": "*"}
    token = issue(policy(describe))
    for label in ("first", "warm"):
        start = time.monotonic()
        status, _ = cli(token, "ec2", "describe-instances", "--max-items", "1")
        print(f"/cli ec2 describe-instances {label}: {time.monotonic() - start:.2f}s ({status})")
        assert status == 200
