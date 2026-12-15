import json
import sys

import pytest
from botocore.exceptions import ReadTimeoutError
from botocore.stub import Stubber

from aws_gate import tokens
from aws_gate_lambda import app, cli, session

from .conftest import POLICY, request, runner_response, runner_result

ARGS = ["ec2", "describe-instances", "--instance-ids", "i-0abc"]


def assert_error(status, body, expected_status, error):
    assert (status, body["error"]) == (expected_status, error)
    assert set(body) == {"error", "message"}


# --- auth -------------------------------------------------------------------------------------


def test_valid_token_on_both_routes(make_token, runner):
    token = make_token(modes=["proxy", "vend"])
    runner[0].add_response("invoke", runner_response(runner_result()))
    assert request("/cli", token, {"args": ARGS})[0] == 200
    assert request("/vend", token)[0] == 200


def test_wrong_secret(make_token):
    token_id, _ = make_token().split(".")
    assert_error(*request("/vend", f"{token_id}.{'0' * 64}"), 401, "GateUnauthorized")


@pytest.mark.parametrize("token", [None, "garbage", "gk_short.abc", "gk_" + "a" * 20 + ".xyz"])
def test_malformed(token):
    assert_error(*request("/cli", token, {"args": ARGS}), 401, "GateUnauthorized")


def test_non_bearer_scheme(make_token):
    event = {
        "rawPath": "/vend",
        "requestContext": {"http": {"method": "POST"}},
        "headers": {"authorization": f"Basic {make_token(modes=['vend'])}"},
    }
    response = app.handler(event)
    assert_error(response["statusCode"], json.loads(response["body"]), 401, "GateUnauthorized")


def test_unknown_token_id():
    assert_error(*request("/vend", "gk_" + "a" * 20 + "." + "0" * 64), 401, "GateUnauthorized")


def test_revoked(make_token):
    token = make_token(modes=["vend"], status="revoked")
    assert_error(*request("/vend", token), 401, "GateUnauthorized")


def test_expired(make_token):
    token = make_token(modes=["vend"], expires_in=-1)
    assert_error(*request("/vend", token), 401, "GateUnauthorized")


@pytest.mark.parametrize(("path", "modes"), [("/cli", ["vend"]), ("/vend", ["proxy"])])
def test_wrong_mode(make_token, path, modes):
    status, body = request(path, make_token(modes=modes), {"args": ARGS})
    assert_error(status, body, 403, "GateForbiddenMode")


def test_vend_token_expiring(make_token):
    token = make_token(modes=["vend"], expires_in=1799)
    assert_error(*request("/vend", token), 403, "GateTokenExpiring")


@pytest.mark.parametrize(("method", "path"), [("GET", "/cli"), ("POST", "/"), ("POST", "/x")])
def test_unknown_route(make_token, method, path):
    assert_error(*request(path, make_token(), method=method), 404, "GateNotFound")


def test_unexpected_dynamodb_error(make_token):
    token = make_token(modes=["vend"])
    with Stubber(session.TABLE.meta.client) as stub:
        stub.add_client_error("get_item", "InternalServerError", http_status_code=500)
        assert_error(*request("/vend", token), 500, "GateInternal")


@pytest.mark.parametrize(
    "body", [None, "not json", [], {}, {"args": []}, {"args": "ec2"}, {"args": ["ec2", 1]}]
)
def test_bad_cli_body(make_token, body):
    token = make_token()
    event_body = body if isinstance(body, str) else json.dumps(body) if body is not None else ""
    response = app.handler(
        {
            "rawPath": "/cli",
            "requestContext": {"http": {"method": "POST"}},
            "headers": {"authorization": f"Bearer {token}"},
            "body": event_body,
        }
    )
    assert_error(response["statusCode"], json.loads(response["body"]), 400, "GateBadRequest")


# --- AssumeRole ------------------------------------------------------------------------------


@pytest.mark.parametrize("code", ["PackedPolicyTooLarge", "MalformedPolicyDocument"])
def test_assume_role_policy_errors(make_token, code):
    with Stubber(session.STS) as stub:
        stub.add_client_error("assume_role", code, "the AWS message", http_status_code=400)
        status, body = request("/vend", make_token(modes=["vend"]))
    assert_error(status, body, 400, "GateBadRequest")
    assert body["message"] == "the AWS message"


def test_assume_role_other_error_is_internal(make_token):
    with Stubber(session.STS) as stub:
        stub.add_client_error("assume_role", "AccessDenied", "nope", http_status_code=403)
        assert_error(*request("/vend", make_token(modes=["vend"])), 500, "GateInternal")


def _token(**fields):
    return {"token_id": "gk_" + "a" * 20, "policy": "{}", "session_seconds": 3600} | fields


def test_assume_role_kwargs_cli_fixed_even_near_expiry():
    kwargs = session.assume_role_kwargs(_token(expires_at=1000 + 60), "/cli", 1000)
    assert kwargs["DurationSeconds"] == 900
    assert kwargs["RoleSessionName"] == kwargs["SourceIdentity"] == "gk_" + "a" * 20
    assert kwargs["RoleArn"] == session.EXEC_ROLE_PREFIX + "default" and kwargs["Policy"] == "{}"


def test_assume_role_kwargs_role_follows_ceiling():
    kwargs = session.assume_role_kwargs(_token(ceiling="teamx", expires_at=10**9), "/cli", 1000)
    assert kwargs["RoleArn"] == "arn:aws:iam::123456789012:role/aws-gate-exec-teamx"


@pytest.mark.parametrize(
    ("session_seconds", "remaining", "expected"),
    [(3600, 86400, 3600), (1800, 86400, 1800), (3600, 2000, 2000), (3600, 1800, 1800)],
)
def test_assume_role_kwargs_vend_clamps(session_seconds, remaining, expected):
    token = _token(session_seconds=session_seconds, expires_at=1000 + remaining)
    assert session.assume_role_kwargs(token, "/vend", 1000)["DurationSeconds"] == expected


def test_assume_role_kwargs_vend_refuses_under_1800():
    with pytest.raises(session.GateError) as e:
        session.assume_role_kwargs(_token(expires_at=1000 + 1799), "/vend", 1000)
    assert e.value.error == "GateTokenExpiring"


# --- /cli --------------------------------------------------------------------------------------


def test_cli_passes_args_and_narrowed_creds(make_token, runner):
    stubber, invocations = runner
    assumed = []

    def record(parsed, **kwargs):
        assumed.append(parsed["Credentials"])

    stubber.add_response("invoke", runner_response(runner_result("hi\n", "warn\n", 3)))
    args = ["--region", "us-west-2", "ec2", "start-instances", "--instance-ids", "i-1"]
    session.STS.meta.events.register("after-call.sts.AssumeRole", record)
    try:
        status, body = request("/cli", make_token(), {"args": args}, base64_body=True)
    finally:
        session.STS.meta.events.unregister("after-call.sts.AssumeRole", record)
    assert (status, body) == (200, {"stdout": "hi\n", "stderr": "warn\n", "exit_code": 3})
    (sent,) = invocations
    assert sent["args"] == args
    creds = assumed[0]
    assert sent["credentials"] == {
        k: creds[k] for k in ("AccessKeyId", "SecretAccessKey", "SessionToken")
    }
    assert sent["credentials"]["AccessKeyId"] != "testing"
    assert "awscli" not in sys.modules


@pytest.mark.parametrize(
    ("error_type", "message", "status", "error"),
    [
        ("Function.ResponseSizeTooLarge", "too big", 413, "GateResponseTooLarge"),
        ("Sandbox.Timedout", "RequestId: x Error: Task timed out", 504, "GateTimeout"),
        ("Runtime.ExitError", "Task timed out after 25.00 seconds", 504, "GateTimeout"),
        ("Runtime.ImportModuleError", "boom", 502, "GateRunnerFailed"),
    ],
)
def test_cli_function_errors(make_token, runner, error_type, message, status, error):
    payload = {"errorType": error_type, "errorMessage": message}
    runner[0].add_response("invoke", runner_response(payload, "Unhandled"))
    assert_error(*request("/cli", make_token(), {"args": ARGS}), status, error)


def test_cli_invoke_client_error(make_token, runner):
    runner[0].add_client_error("invoke", "TooManyRequestsException", http_status_code=429)
    assert_error(*request("/cli", make_token(), {"args": ARGS}), 502, "GateRunnerFailed")


def test_cli_read_timeout_is_not_retried(make_token):
    sends = []

    def time_out(request, **kwargs):
        sends.append(request)
        raise ReadTimeoutError(endpoint_url=request.url)

    cli.LAMBDA.meta.events.register_first("before-send.lambda.Invoke", time_out)
    try:
        assert_error(*request("/cli", make_token(), {"args": ARGS}), 504, "GateTimeout")
    finally:
        cli.LAMBDA.meta.events.unregister("before-send.lambda.Invoke", time_out)
    assert len(sends) == 1


def test_cli_response_over_cap(make_token, runner, monkeypatch):
    monkeypatch.setattr(app, "MAX_RESPONSE_BYTES", 1000)
    runner[0].add_response("invoke", runner_response(runner_result("x" * 990)))
    assert_error(*request("/cli", make_token(), {"args": ARGS}), 413, "GateResponseTooLarge")


# --- vend hint ---------------------------------------------------------------------------------


def test_vend_hint_for_vend_token(make_token, runner):
    runner[0].add_response("invoke", runner_response(runner_result("", "bad", 2, True)))
    args = ["s3", "ls", "s3://my bucket"]
    _, body = request("/cli", make_token(modes=["proxy", "vend"]), {"args": args})
    assert body["stderr"].startswith("bad\naws-gate: this command isn't available")
    assert "aws --profile gate ... with AWS CLI v2." in body["stderr"]
    assert "my bucket" not in body["stderr"]
    assert cli.VEND_DOCS in body["stderr"]


def test_vend_hint_for_proxy_only_token(make_token, runner):
    runner[0].add_response("invoke", runner_response(runner_result("", "bad\n", 2, True)))
    _, body = request("/cli", make_token(), {"args": ["s3", "ls"]})
    assert body["stderr"] == "bad\n" + cli.vend_hint(["proxy"])
    assert "Ask your token's issuer for vend access" in body["stderr"]


def test_no_hint_without_flag(make_token, runner):
    runner[0].add_response("invoke", runner_response(runner_result("", "usage\n", 2)))
    _, body = request("/cli", make_token(modes=["proxy", "vend"]), {"args": ["ec2", "x"]})
    assert body["stderr"] == "usage\n"


# --- /vend -------------------------------------------------------------------------------------


def test_vend_shape(make_token):
    status, body = request("/vend", make_token(modes=["vend"]))
    assert status == 200
    assert set(body) == {"Version", "AccessKeyId", "SecretAccessKey", "SessionToken", "Expiration"}
    assert body["Version"] == 1 and body["AccessKeyId"] != "testing"
    assert body["Expiration"].endswith("+00:00")


# --- logging -----------------------------------------------------------------------------------


def test_logs_carry_no_secrets_args_or_output(make_token, runner, root_log):
    token = make_token(modes=["proxy", "vend"])
    runner[0].add_response("invoke", runner_response(runner_result("STDOUT-MARKER", "", 0)))
    args = ["--region", "us-east-1", "ec2", "describe-instances", "--instance-ids", "i-SECRETARG"]
    request("/cli", token, {"args": args})
    _, vended = request("/vend", token)
    text = "\n".join(r.getMessage() for r in root_log)
    secrets = [token.split(".")[1], vended["SecretAccessKey"], vended["SessionToken"]]
    for leak in [*secrets, "i-SECRETARG", "STDOUT-MARKER"]:
        assert leak not in text
    lines = [json.loads(r.getMessage()) for r in root_log if r.name == "aws_gate"]
    assert lines[0] | {"duration_ms": 0} == {
        "token_id": token.split(".")[0],
        "owner": "alice",
        "endpoint": "/cli",
        "service": "ec2",
        "command": "describe-instances",
        "outcome": 0,
        "duration_ms": 0,
    }
    assert lines[1]["outcome"] == "ok" and lines[1]["endpoint"] == "/vend"


def test_bad_body_is_authenticated_first(make_token, root_log):
    assert_error(*request("/cli", "nope", {"args": []}), 401, "GateUnauthorized")
    token = make_token()
    assert_error(*request("/cli", token, {"args": []}), 400, "GateBadRequest")
    lines = [json.loads(r.getMessage()) for r in root_log if r.name == "aws_gate"]
    assert lines[1]["token_id"] == token.split(".")[0]


def test_log_marks_malformed_token(root_log):
    request("/vend", "nope")
    (line,) = [json.loads(r.getMessage()) for r in root_log if r.name == "aws_gate"]
    assert line["token_id"] == "malformed" and line["outcome"] == "GateUnauthorized"


@pytest.mark.parametrize(
    ("args", "words"),
    [
        (["ec2", "start-instances", "--instance-ids", "i-1"], ["ec2", "start-instances"]),
        (["--region", "us-east-1", "--output", "text", "sts", "x"], ["sts", "x"]),
        (["--debug", "s3api", "list-buckets"], ["s3api", "list-buckets"]),
        (["--query", "Reservations", "EC2", "a b"], ["invalid", "invalid"]),
        (["--version"], [None, None]),
        (["--reg", "us-west-2", "sts", "get-caller-identity"], ["sts", "get-caller-identity"]),
        (["--que", "secret-value", "ec2", "x"], ["ec2", "x"]),
        (["--region=us-west-2", "sts", "x"], ["sts", "x"]),
    ],
)
def test_command_words(args, words):
    assert app.command_words(args) == words


def test_token_round_trip():
    token_id, token, secret_hash = tokens.generate()
    parsed = tokens.parse(token)
    assert parsed and parsed[0] == token_id and tokens.verify(parsed[1], secret_hash)
    assert not tokens.verify("0" * 64, secret_hash)
    assert tokens.parse(token + "0") is None


@pytest.mark.parametrize("payload", [b"not json", b'{"stdout": ""}', b'"a string"'])
def test_malformed_runner_payload(make_token, runner, payload):
    import io

    from botocore.response import StreamingBody

    response = {"StatusCode": 200, "Payload": StreamingBody(io.BytesIO(payload), len(payload))}
    runner[0].add_response("invoke", response)
    assert_error(*request("/cli", make_token(), {"args": ARGS}), 502, "GateRunnerFailed")


@pytest.mark.parametrize(
    ("path", "modes", "session_seconds", "expires_in", "duration"),
    [
        ("/cli", ["proxy"], 3600, 86400, 900),
        ("/vend", ["vend"], 3600, 86400, 3600),
        ("/vend", ["vend"], 3600, 2400, 2400),  # clamped to the token's expiry
    ],
)
def test_assume_role_parameters_sent(
    make_token, runner, path, modes, session_seconds, expires_in, duration
):
    """What the handler actually sends: moto enforces neither session policies nor trust."""
    sent = []

    def record(params, **kwargs):
        sent.append(dict(params))

    if path == "/cli":
        runner[0].add_response("invoke", runner_response(runner_result()))
    token = make_token(modes=modes, session_seconds=session_seconds, expires_in=expires_in)
    session.STS.meta.events.register("before-parameter-build.sts.AssumeRole", record)
    try:
        status, _ = request(path, token, {"args": ARGS} if path == "/cli" else None)
    finally:
        session.STS.meta.events.unregister("before-parameter-build.sts.AssumeRole", record)
    assert status == 200
    (params,) = sent
    token_id = token.split(".")[0]
    assert params["Policy"] == POLICY
    assert params["RoleSessionName"] == params["SourceIdentity"] == token_id
    assert params["RoleArn"] == session.EXEC_ROLE_PREFIX + "teamx"
    assert abs(params["DurationSeconds"] - duration) <= 2


def test_runner_input_too_large(make_token, runner):
    runner[0].add_client_error("invoke", "RequestTooLargeException", "too big", 413)
    assert_error(*request("/cli", make_token(), {"args": ARGS}), 400, "GateBadRequest")
