"""``POST /cli``: run the user's AWS CLI arguments in the runner Lambda."""

import json
import os

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, ReadTimeoutError

from aws_gate_lambda.session import GateError

VEND_DOCS = "https://github.com/scope-lab-vu/aws-gate/blob/main/docs/client.md#vend"
RUNNER_FUNCTION = os.environ["GATE_RUNNER_FUNCTION"]
# No retries: a retried invoke would re-run non-idempotent commands such as stop-instances.
LAMBDA = boto3.client(
    "lambda",
    config=Config(retries={"total_max_attempts": 1}, connect_timeout=2, read_timeout=35),
)


def parse_args(body: dict) -> list[str]:
    args = body.get("args")
    if not args or not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise GateError("GateBadRequest", 'body must be {"args": [<non-empty list of strings>]}')
    return args


def vend_hint(modes: list[str]) -> str:
    # No echo of the args: the client has already replaced file:// values with file contents.
    lead = "aws-gate: this command isn't available through the proxy (or check the spelling)."
    if "vend" in modes:
        return (
            f"{lead} Your token also allows vend: set up the gate profile ({VEND_DOCS}) and run "
            "the same command as aws --profile gate ... with AWS CLI v2.\n"
        )
    return f"{lead} Ask your token's issuer for vend access ({VEND_DOCS}).\n"


def run(args: list[str], credentials: dict, modes: list[str]) -> dict:
    creds = {k: credentials[k] for k in ("AccessKeyId", "SecretAccessKey", "SessionToken")}
    try:
        response = LAMBDA.invoke(
            FunctionName=RUNNER_FUNCTION,
            Payload=json.dumps({"args": args, "credentials": creds}),
        )
    except ReadTimeoutError as e:
        raise GateError("GateTimeout", "the command timed out") from e
    except LAMBDA.exceptions.RequestTooLargeException as e:
        raise GateError("GateBadRequest", "the command's input is too large") from e
    except (BotoCoreError, ClientError) as e:
        raise GateError("GateRunnerFailed", "the runner could not be invoked") from e
    try:
        payload = json.loads(response["Payload"].read())
    except ValueError as e:
        raise GateError("GateRunnerFailed", "the runner failed") from e
    if "FunctionError" in response:
        error = payload if isinstance(payload, dict) else {}
        error_type = error.get("errorType", "")
        if error_type == "Function.ResponseSizeTooLarge":
            raise GateError("GateResponseTooLarge", "the command's output is too large")
        if error_type == "Sandbox.Timedout" or "Task timed out" in str(
            error.get("errorMessage", "")
        ):
            raise GateError("GateTimeout", "the command timed out")
        raise GateError("GateRunnerFailed", "the runner failed")
    try:
        result = {k: payload[k] for k in ("stdout", "stderr", "exit_code")}
        unsupported = payload["unsupported"]
    except (KeyError, TypeError) as e:
        raise GateError("GateRunnerFailed", "the runner failed") from e
    if unsupported:
        stderr = result["stderr"]
        sep = "\n" if stderr and not stderr.endswith("\n") else ""
        result["stderr"] = stderr + sep + vend_hint(modes)
    return result
