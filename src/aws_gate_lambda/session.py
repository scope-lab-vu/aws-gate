"""Token checks and the AssumeRole that narrows every request to the token's policy."""

import os

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from aws_gate import tokens

CLI_SESSION_SECONDS = 900
MIN_VEND_SECONDS = 1800

# Bounded well inside the gate's 45 s timeout (the defaults are 60 s connect and read, three
# attempts), so a hung dependency surfaces as a gate error, not the Function URL's bare 502.
FAST = Config(connect_timeout=1, read_timeout=3, retries={"mode": "standard", "max_attempts": 2})
TABLE = boto3.resource("dynamodb", config=FAST).Table(os.environ["GATE_TABLE"])
STS = boto3.client("sts", config=FAST)
EXEC_ROLE_PREFIX = os.environ["GATE_EXEC_ROLE_PREFIX"]  # + ceiling name

STATUS = {
    "GateBadRequest": 400,
    "GateUnauthorized": 401,
    "GateForbiddenMode": 403,
    "GateTokenExpiring": 403,
    "GateNotFound": 404,
    "GateResponseTooLarge": 413,
    "GateInternal": 500,
    "GateRunnerFailed": 502,
    "GateTimeout": 504,
}


class GateError(Exception):
    def __init__(self, error: str, message: str):
        super().__init__(message)
        self.error, self.message, self.status = error, message, STATUS[error]


def authenticate(authorization: str | None, mode: str, now: int, log: dict) -> dict:
    """Return the token's item if it is valid and allows ``mode``; fill ``log`` as it goes."""
    scheme, _, token = (authorization or "").partition(" ")
    parsed = tokens.parse(token.strip()) if scheme.lower() == "bearer" else None
    if not parsed:
        log["token_id"] = "malformed"
        raise GateError("GateUnauthorized", "missing or malformed bearer token")
    token_id, secret = parsed
    log["token_id"] = token_id
    item = TABLE.get_item(Key={"token_id": token_id}, ConsistentRead=True).get("Item")
    if not item or not tokens.verify(secret, item["secret_hash"]):
        raise GateError("GateUnauthorized", "invalid token")
    log["owner"] = item["owner"]
    if item["status"] != "active":
        raise GateError("GateUnauthorized", "token revoked")
    if int(item["expires_at"]) <= now:
        raise GateError("GateUnauthorized", "token expired")
    if mode not in item["modes"]:
        raise GateError("GateForbiddenMode", f"token does not allow {mode} mode")
    return item


def assume_role_kwargs(token: dict, endpoint: str, now: int) -> dict:
    """AssumeRole arguments: ``/cli`` creds stay in AWS; vended creds never outlive the token."""
    if endpoint == "/cli":
        duration = CLI_SESSION_SECONDS
    else:
        duration = min(int(token["session_seconds"]), int(token["expires_at"]) - now)
        if duration < MIN_VEND_SECONDS:
            raise GateError(
                "GateTokenExpiring",
                f"token expires in under {MIN_VEND_SECONDS} s; ask its issuer for a new one",
            )
    return {
        # Tokens issued before ceilings existed carry none; they were all on today's default.
        "RoleArn": EXEC_ROLE_PREFIX + token.get("ceiling", "default"),
        "RoleSessionName": token["token_id"],
        "SourceIdentity": token["token_id"],
        "Policy": token["policy"],
        "DurationSeconds": duration,
    }


def assume(kwargs: dict) -> dict:
    """Return the narrowed ``Credentials``; a policy STS rejects is the caller's error."""
    try:
        return STS.assume_role(**kwargs)["Credentials"]
    except ClientError as e:
        error = e.response["Error"]
        if error.get("Code") in ("PackedPolicyTooLarge", "MalformedPolicyDocument"):
            raise GateError("GateBadRequest", error.get("Message", error["Code"])) from e
        raise
