"""End-to-end checks against a deployed gate. Skipped unless E2E=1.

Environment:
  AWS_GATE_URL            the gate's Function URL (no trailing slash)
  AWS_GATE_REGION         region of the stack (default us-east-1)
  AWS_GATE_PREFIX         resource prefix (default aws-gate)
  E2E_INSTANCE_ID         an instance the scoped test token may act on
  E2E_OTHER_INSTANCE_ID   optional: a real second instance it may not
  E2E_IAM_CEILING         optional: a ceiling with iam = true; its tests skip without it
  AWS_GATE_CLIENT         the built Go client (default build/aws-gate)

Tokens are issued on the "default" ceiling unless a test names another. Operator credentials
must be configured. Changes are limited to the gate's own table and revocation policies, plus,
for the IAM ceiling test, a role, instance profile and policy under the ceiling's path that it
deletes again, and an Auto Scaling service-linked role with a test suffix that it deletes
too (it also needs iam:SimulatePrincipalPolicy); teardown revokes every test token and
rebuilds. Mutating EC2 calls use --dry-run: DryRunOperation means allowed,
UnauthorizedOperation means denied.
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
IAM_CEILING = os.getenv("E2E_IAM_CEILING", "")
CEILINGS = ["default", *([IAM_CEILING] if IAM_CEILING else [])]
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
    """``issue(policy_doc, modes, ceiling)`` creates an e2e token; teardown revokes them all."""
    issued = []

    def _issue(document, modes="proxy", ceiling="default"):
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
            "--ceiling",
            ceiling,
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


def run_cli(token, *args, **options):
    """``/cli`` with keyword options as ``--kebab-case value`` pairs."""
    for name, value in options.items():
        args += (f"--{name.replace('_', '-')}", value)
    status, body = cli(token, *args)
    assert status == 200, (args, body)
    return args, body


def ok(token, *args, **options):
    args, body = run_cli(token, *args, **options)
    assert body["exit_code"] == 0, (args, body)


def denied(token, *args, **options):
    args, body = run_cli(token, *args, **options)
    assert body["exit_code"] != 0 and "explicit deny" in body["stderr"], (args, body)


def test_allow_all_token_stays_inside_ceiling_and_guardrails(issue):
    """Works with any ceiling, including PowerUserAccess: IAM and all of STS are always out
    of reach of a ceiling without iam."""
    token = issue(policy({"Effect": "Allow", "Action": "*", "Resource": "*"}))
    # A user that doesn't exist: a regressed deny fails the test without creating anything.
    denied(token, "iam", "delete-user", user_name="aws-gate-e2e-none")
    denied(token, "iam", "list-roles")  # account-level IAM (resource *)
    other_role = "arn:aws:iam::123456789012:role/x"
    denied(token, "sts", "assume-role", role_arn=other_role, role_session_name="e2e-check")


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


@pytest.mark.skipif(
    IAM_CEILING in ("", "default"), reason="E2E_IAM_CEILING not set to a ceiling other than default"
)
def test_iam_ceiling(aws, issue):
    """Under its path a token manages IAM only with the boundary, and a role it makes can do
    no more than its exec role, even with AdministratorAccess attached."""
    session, account = aws
    iam = session.client("iam")
    arn = f"arn:aws:iam::{account}"
    path = f"/{PREFIX}/{IAM_CEILING}/"
    boundary = f"{arn}:policy/{PREFIX}-ceiling-{IAM_CEILING}"
    exec_role = f"{PREFIX}-exec-{IAM_CEILING}"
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
    allow_all = policy({"Effect": "Allow", "Action": "*", "Resource": "*"})
    token = issue(allow_all, ceiling=IAM_CEILING)
    run = f"e2e-{token[3:15]}"  # unique per run
    admin_policy = "arn:aws:iam::aws:policy/AdministratorAccess"
    own_policy = f"{arn}:policy{path}{run}"

    def can(operation, **options):
        ok(token, "iam", operation, **options)

    def cannot(operation, **options):
        denied(token, "iam", operation, **options)

    new_role = {"role_name": run, "assume_role_policy_document": trust}
    bounded = new_role | {"permissions_boundary": boundary}
    try:
        cannot("create-role", path=path, **new_role)  # no boundary
        cannot("create-role", **bounded)  # at /
        cannot("create-role", path=f"/{PREFIX}/{IAM_CEILING}x/", **bounded)  # another path
        squat = bounded | {"role_name": f"{PREFIX}-exec-{run}"}  # names are unique across paths
        cannot("create-role", path=path, **squat)
        # Another ceiling's token can't use this path.
        denied(issue(allow_all), "iam", "create-role", path=path, **bounded)

        can("create-role", path=path, **bounded)
        can("attach-role-policy", role_name=run, policy_arn=admin_policy)
        cannot("delete-role-permissions-boundary", role_name=run)
        cannot("put-role-permissions-boundary", role_name=run, permissions_boundary=admin_policy)
        can("create-policy", policy_name=run, path=path, policy_document=permissions)
        can("attach-role-policy", role_name=run, policy_arn=own_policy)
        guardrails = f"{arn}:policy/{PREFIX}-guardrails"
        cannot("attach-role-policy", role_name=run, policy_arn=guardrails)
        can("get-policy", policy_arn=admin_policy)  # Terraform reads AWS managed policies

        # The gate's own IAM stays out of reach. These would change nothing if allowed: an
        # explicit deny comes before NoSuchEntity.
        cannot("delete-role-policy", role_name=exec_role, policy_name="e2e-none")
        for gate_policy in (boundary, guardrails):
            cannot("delete-policy-version", policy_arn=gate_policy, version_id="v999")
        # PassRole scope: a role outside the path can't go into an instance profile.
        can("create-instance-profile", instance_profile_name=run, path=path)
        cannot("add-role-to-instance-profile", instance_profile_name=run, role_name=exec_role)
        can("add-role-to-instance-profile", instance_profile_name=run, role_name=run)
        # Checks that the exemption covers everything CreateServiceLinkedRole checks.
        can("create-service-linked-role", aws_service_name=AUTOSCALING, custom_suffix=run)

        # The boundary caps the role at the exec role: once AdministratorAccess has
        # propagated, it may do what exec may and nothing exec may not. Decisions are compared
        # as strings: a boundary missing the guardrails would give the role implicitDeny where
        # exec gets explicitDeny.
        def decision(role_arn, action, resource):
            return iam.simulate_principal_policy(
                PolicySourceArn=role_arn, ActionNames=[action], ResourceArns=[resource]
            )["EvaluationResults"][0]["EvalDecision"]

        role_arn, exec_arn = f"{arn}:role{path}{run}", f"{arn}:role/{exec_role}"
        deadline = time.monotonic() + 60
        while decision(role_arn, "iam:GetRole", role_arn) != "allowed":
            assert time.monotonic() < deadline, "the role never got AdministratorAccess"
            time.sleep(5)
        cases = (
            ("ec2:DescribeInstances", "*"),
            ("s3:ListAllMyBuckets", "*"),
            ("lambda:ListFunctions", "*"),
            ("dynamodb:PutItem", f"arn:aws:dynamodb:{REGION}:{account}:table/{PREFIX}-tokens"),
            ("iam:CreateUser", f"{arn}:user/{run}"),
            ("iam:CreateRole", f"{arn}:role{path}{run}x"),  # allowed only with the boundary
            ("sts:AssumeRole", exec_arn),
        )
        expected = [decision(exec_arn, action, resource) for action, resource in cases]
        assert "allowed" in expected, "the ceiling grants none of the compared actions"
        for (action, resource), want in zip(cases, expected, strict=True):
            assert decision(role_arn, action, resource) == want, action
    finally:
        cleanup(iam, run, own_policy)


AUTOSCALING = "autoscaling.amazonaws.com"


def cleanup(iam, name, policy_arn):
    """Delete what the IAM ceiling test may have made, ignoring what isn't there."""
    missing = iam.exceptions.NoSuchEntityException
    with contextlib.suppress(missing):  # also removes exec, should the PassRole deny regress
        for r in iam.get_instance_profile(InstanceProfileName=name)["InstanceProfile"]["Roles"]:
            iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=r["RoleName"])
        iam.delete_instance_profile(InstanceProfileName=name)
    for role in (name, f"{PREFIX}-exec-{name}"):  # the second only if the squat deny regressed
        with contextlib.suppress(missing):
            for p in iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]:
                iam.detach_role_policy(RoleName=role, PolicyArn=p["PolicyArn"])
            iam.delete_role(RoleName=role)
    with contextlib.suppress(missing):
        iam.delete_policy(PolicyArn=policy_arn)
    with contextlib.suppress(missing):  # deleted asynchronously
        iam.delete_service_linked_role(RoleName=f"AWSServiceRoleForAutoScaling_{name}")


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


@pytest.mark.parametrize("ceiling", CEILINGS)
def test_vend_then_revoke(aws, issue, ceiling):
    import boto3
    from botocore.exceptions import ClientError

    _, account = aws
    statement = {
        "Effect": "Allow",
        "Action": "ec2:StartInstances",
        "Resource": instance_arn(account, INSTANCE),
    }
    token = issue(policy(statement), "proxy,vend", ceiling)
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


@pytest.mark.parametrize("ceiling", CEILINGS)
def test_operator_cannot_assume_exec(aws, ceiling):
    from botocore.exceptions import ClientError

    session, account = aws
    with pytest.raises(ClientError) as e:
        session.client("sts").assume_role(
            RoleArn=f"arn:aws:iam::{account}:role/{PREFIX}-exec-{ceiling}",
            RoleSessionName="gk_operator",
        )
    assert e.value.response["Error"]["Code"] == "AccessDenied"


@pytest.mark.parametrize("ceiling", CEILINGS)
def test_exec_trust_policy(aws, ceiling):
    session, _ = aws
    trust = session.client("iam").get_role(RoleName=f"{PREFIX}-exec-{ceiling}")["Role"]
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
