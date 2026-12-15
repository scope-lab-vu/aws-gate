import json
import os

import awscli
import pytest

from aws_gate_lambda import runner

from .conftest import BASE, PORT

MOTO = ("127.0.0.1", PORT)
UNKNOWN_ID = "i-0123456789abcdef0"


def assert_ok(r):
    assert r["exit_code"] == 0 and not r["unsupported"], r["stderr"]
    return r["stdout"]


def assert_parsed(r):
    """The arguments parsed: no argparse exit and no unknown options (moto coverage aside)."""
    assert r["exit_code"] != 2 and "Unknown options" not in r["stderr"], r["stderr"]
    assert not r["unsupported"]


# --- behaviour ---------------------------------------------------------------------------------


def test_describe_text_output(run, instances):
    query = "Reservations[].Instances[].InstanceId"
    out = assert_ok(run("ec2", "describe-instances", "--query", query, "--output", "text"))
    assert set(instances) <= set(out.split())


def test_start_instances(run, instances):
    out = json.loads(assert_ok(run("ec2", "start-instances", "--instance-ids", instances[0])))
    assert out["StartingInstances"][0]["InstanceId"] == instances[0]


def test_pagination_spans_reservations(run, instances, audit):
    query = "Reservations[].Instances[].InstanceId"
    r = run("ec2", "describe-instances", "--page-size", "1", "--query", query)
    assert set(instances) <= set(json.loads(assert_ok(r)))
    assert sum(1 for e in audit.events if e[0] == "connect") >= 1


def test_run_instances_count(run):
    r = run("ec2", "run-instances", "--image-id", "ami-12c6146b", "--count", "2")
    assert len(json.loads(assert_ok(r))["Instances"]) == 2


def test_security_group_shortcuts(run):
    group = json.loads(
        assert_ok(run("ec2", "create-security-group", "--group-name", "ssh", "--description", "d"))
    )["GroupId"]
    rule = ["--protocol", "tcp", "--port", "22", "--cidr", "10.0.0.0/8"]
    assert_ok(run("ec2", "authorize-security-group-ingress", "--group-id", group, *rule))
    query = "SecurityGroups[0].IpPermissions[0]"
    perm = json.loads(
        assert_ok(run("ec2", "describe-security-groups", "--group-ids", group, "--query", query))
    )
    assert (perm["FromPort"], perm["ToPort"], perm["IpRanges"][0]["CidrIp"]) == (
        22,
        22,
        "10.0.0.0/8",
    )


@pytest.mark.parametrize("instance_id", [UNKNOWN_ID, "Unknown options: x"])
def test_aws_errors_are_not_unsupported(run, instance_id):
    r = run("ec2", "describe-instances", "--instance-ids", instance_id)
    assert r["exit_code"] != 0 and not r["unsupported"]
    assert "DescribeInstances operation" in r["stderr"]


def test_alternating_tokens_never_mix(run, token_creds):
    names = list(token_creds)
    for name in names + names + names:
        r = run(
            "sts",
            "get-caller-identity",
            "--query",
            "Arn",
            "--output",
            "text",
            creds=token_creds[name],
        )
        assert assert_ok(r).strip().endswith(f"assumed-role/aws-gate-exec-default/{name}")
        assert all(other not in r["stdout"] + r["stderr"] for other in names if other != name)


@pytest.mark.parametrize(
    "args",
    [
        ["s3api", "list-buckets"],
        ["configservice", "describe-config-rules"],
        ["deploy", "list-applications"],
        [
            "sns",
            "subscribe",
            "--topic-arn",
            "arn:aws:sns:us-east-1:123456789012:t",
            "--protocol",
            "email",
            "--notification-endpoint",
            "e",
        ],
        ["route53", "get-traffic-policy", "--id", "x", "--traffic-policy-version", "1"],
    ],
)
def test_documented_names_parse(run, args):
    assert_parsed(run(*args))


def test_version(run):
    r = run("--version")
    assert r["exit_code"] == 0 and r["stdout"].startswith(f"aws-cli/{awscli.__version__} ")
    assert awscli.__version__ == "1.46.3"


def test_missing_required_argument_is_usage_error(run):
    r = run("ec2", "start-instances")
    assert r["exit_code"] == 2 and not r["unsupported"]
    assert "aws: error: the following arguments are required: --instance-ids" in r["stderr"]


@pytest.mark.parametrize(
    "args",
    [
        ["ec2", "describe-instances", "--output", "yaml"],
        ["ec2", "describe-instances", "--max-items", "x"],
    ],
)
def test_other_argparse_errors_get_no_hint(run, args):
    r = run(*args)
    assert r["exit_code"] == 2 and not r["unsupported"]


@pytest.mark.parametrize("args", [["nosuchservice", "x"], ["ec2", "start-instancez"]])
def test_unknown_command_is_unsupported(run, args):
    r = run(*args)
    assert r["exit_code"] == 2 and r["unsupported"]


def test_no_args_does_not_raise(run):
    r = run()
    assert r["exit_code"] == 2 and not r["unsupported"]


# --- lockdown ----------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def secret_file(tmp_path_factory):
    path = tmp_path_factory.mktemp("lockdown") / "secret.txt"
    path.write_text("TOPSECRETCONTENT\n")
    return str(path)


def assert_never_read(r, audit, path):
    assert "TOPSECRETCONTENT" not in r["stdout"] + r["stderr"]
    assert ("open", path) not in audit.events
    assert not [e for e in audit.events if e[0] in ("open", "spawn")], audit.events
    assert all(e[1] == MOTO for e in audit.events if e[0] == "connect"), audit.events


@pytest.mark.parametrize("scheme", ["file://", "fileb://"])
def test_file_uri_stays_literal_in_plain_value(run, audit, secret_file, scheme):
    name = f"literal-{scheme[:-3]}"
    r = run(
        "ec2", "create-security-group", "--group-name", name, "--description", scheme + secret_file
    )
    assert_ok(r)
    assert_never_read(r, audit, secret_file)
    query = "SecurityGroups[0].Description"
    filters = f"Name=group-name,Values={name}"
    out = run("ec2", "describe-security-groups", "--filters", filters, "--query", query)
    assert json.loads(assert_ok(out)) == scheme + secret_file


@pytest.mark.parametrize("scheme", ["file://", "fileb://"])
def test_file_uri_stays_literal_in_shorthand(run, audit, instances, secret_file, scheme):
    r = run(
        "ec2",
        "create-tags",
        "--resources",
        instances[0],
        "--tags",
        f"Key=k,Value@={scheme}{secret_file}",
    )
    assert_ok(r)
    assert_never_read(r, audit, secret_file)


@pytest.mark.parametrize("scheme", ["file://", "fileb://"])
def test_file_uri_stays_literal_in_cli_input_json(run, audit, secret_file, scheme):
    r = run("ec2", "create-tags", "--cli-input-json", scheme + secret_file)
    assert r["exit_code"] == 255 and f"JSON received: {scheme}{secret_file}" in r["stderr"]
    assert_never_read(r, audit, secret_file)


def test_http_uri_stays_literal(run, audit):
    url = "http://169.254.169.254/latest/meta-data/"
    r = run("ec2", "create-security-group", "--group-name", "imds", "--description", url)
    assert_ok(r)
    assert all(e[1] == MOTO for e in audit.events if e[0] == "connect")


@pytest.mark.parametrize(
    "args",
    [
        ["s3", "ls"],
        ["s3", "cp", "a", "b"],
        ["ec2", "wait", "instance-running"],
        ["eks", "update-kubeconfig", "--name", "x"],
        ["configure", "list"],
    ],
)
def test_hand_written_commands_are_unknown(run, audit, args):
    r = run(*args)
    assert r["exit_code"] == 2 and r["unsupported"]
    assert not [e for e in audit.events if e[0] in ("open", "spawn", "connect")]


def test_priv_launch_key_is_unknown_option(run, audit):
    r = run("ec2", "get-password-data", "--instance-id", "i-1", "--priv-launch-key", "/etc/hosts")
    assert r["exit_code"] == 255 and r["unsupported"]
    assert "Unknown options: --priv-launch-key" in r["stderr"]
    assert ("open", "/etc/hosts") not in audit.events


@pytest.mark.parametrize(
    ("flags", "named"),
    [
        (["--debug"], "--debug"),
        (["--endpoint-url", "http://x"], "--endpoint-url"),
        (["--endpoint-url=http://x"], "--endpoint-url"),
        (["--endp", "http://x"], "--endpoint-url"),
        (["--profile", "x"], "--profile"),
        (["--no-verify-ssl"], "--no-verify-ssl"),
        (["--ca-bundle", "/nonexistent/ca.pem"], "--ca-bundle"),
        (["--no-sign-request"], "--no-sign-request"),
        (["--cli-read-timeout", "99"], "--cli-read-timeout"),
        (["--cli-connect-timeout", "99"], "--cli-connect-timeout"),
        (["--endpoint-url="], "--endpoint-url"),
        (["--profile", ""], "--profile"),
        (["--ca-bundle", ""], "--ca-bundle"),
    ],
)
def test_globals_refused(run, audit, flags, named):
    r = run(*flags, "sts", "get-caller-identity")
    assert r["exit_code"] == 255 and r["unsupported"]
    assert "aws-gate does not allow" in r["stderr"] and named in r["stderr"]
    assert not [e for e in audit.events if e[0] in ("open", "connect")]


def test_abbreviated_globals_all_caught(run):
    r = run("--endp", "http://x", "--deb", "sts", "get-caller-identity")
    assert "--debug" in r["stderr"] and "--endpoint-url" in r["stderr"] and r["unsupported"]


@pytest.mark.parametrize("region", ["evil.example.com#", "127.0.0.1:1", "x/"])
def test_hostile_region_rejected_before_connect(run, audit, region):
    # --region is the one endpoint-affecting global still allowed; botocore validates it.
    r = run("--region", region, "sts", "get-caller-identity")
    assert r["exit_code"] != 0
    assert not [e for e in audit.events if e[0] == "connect"]


@pytest.mark.parametrize("flags", [["--region", "us-west-2"], ["--v2-debug"]])
def test_allowed_globals(run, flags):
    assert_ok(run(*flags, "sts", "get-caller-identity"))


@pytest.mark.parametrize(
    ("args", "page"),
    [
        (["help"], "index.html"),
        (["ec2", "help"], "ec2/index.html"),
        (["ec2", "start-instances", "help"], "ec2/start-instances.html"),
    ],
)
def test_help_prints_docs_link(run, audit, args, page):
    r = run(*args)
    assert r["exit_code"] == 252 and not r["unsupported"] and not r["stdout"]
    assert r["stderr"] == f"help is not available through aws-gate; see {runner.DOCS_URL}{page}\n"
    assert not [e for e in audit.events if e[0] == "spawn"]


def test_help_as_a_value(run):
    assert_ok(run("ec2", "create-security-group", "--group-name", "h", "--description", "help"))


@pytest.mark.parametrize(
    "args",
    [
        ["s3api", "put-object", "--bucket", "b", "--key", "k", "--body", "/nonexistent"],
        ["s3api", "get-object", "--bucket", "b", "--key", "k", "/nonexistent/out"],
        ["logs", "start-live-tail", "--log-group-identifiers", "a"],
    ],
)
def test_streaming_operations_refused(run, audit, args):
    r = run(*args)
    assert r["exit_code"] == 255 and r["unsupported"]
    assert "streams data" in r["stderr"] and "Blob values" not in r["stderr"]
    assert not [e for e in audit.events if e[0] in ("open", "connect")]


def test_alias_file_does_not_exist():
    assert not os.path.exists(runner.ALIAS_FILE)
    assert (
        runner._build_driver(
            {"AccessKeyId": "a", "SecretAccessKey": "b", "SessionToken": "c"}, {}
        ).alias_loader._filename
        == runner.ALIAS_FILE
    )


def test_lockdown_resolves(monkeypatch):
    """What the lockdown actually resolves to, not just which env vars are set."""
    seen = {}
    build = runner._build_driver

    def build_and_watch(credentials, state):
        driver = build(credentials, state)
        seen["session"] = driver.session

        def record(parsed_args, **kwargs):
            seen["timeouts"] = (parsed_args.connect_timeout, parsed_args.read_timeout)

        driver.session.get_component("event_emitter").register_last("top-level-args-parsed", record)
        return driver

    monkeypatch.setattr(runner, "_build_driver", build_and_watch)
    assert_ok(runner.handler({"args": ["sts", "get-caller-identity"], "credentials": BASE}))
    assert seen["timeouts"] == (5, 15)
    session = seen["session"]
    for name in ("config_file", "credentials_file"):
        assert session.get_config_variable(name) == "/dev/null"
    awscli_dir = os.path.dirname(awscli.__file__)
    for path in runner.LOADER.search_paths:
        assert path.startswith((awscli_dir, runner._MISSING)), path


def test_internal_error_logs_type_only(monkeypatch, root_log):
    def boom(credentials, state):
        raise ValueError("secret-arg-value")

    monkeypatch.setattr(runner, "_build_driver", boom)
    r = runner.handler({"args": ["sts", "get-caller-identity"], "credentials": BASE})
    assert r["exit_code"] == 255 and "internal error" in r["stderr"]
    text = "\n".join(rec.getMessage() for rec in root_log)
    assert "ValueError" in text and "secret-arg-value" not in text


def test_bundled_botocore_only():
    import sys

    assert sys.modules["botocore"].__file__.startswith(os.path.dirname(awscli.__file__))
    assert "boto3" not in sys.modules


# --- logging -----------------------------------------------------------------------------------


def test_logs_carry_no_values_or_session_tokens(run, root_log, instances, token_creds):
    import logging

    creds = next(iter(token_creds.values()))
    for _ in range(3):
        run("ec2", "describe-instances", "--instance-ids", instances[1], creds=creds)
        run(
            "ec2",
            "create-security-group",
            "--group-name",
            "log-check",
            "--description",
            "desc-value-xyz",
            creds=creds,
        )
        assert logging.getLogger("awscli").handlers == []
    text = "\n".join(r.getMessage() for r in root_log)
    for leak in (instances[1], "desc-value-xyz", creds["SessionToken"], creds["SecretAccessKey"]):
        assert leak not in text
