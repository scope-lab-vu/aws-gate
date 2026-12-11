"""Gate Lambda: routes ``POST /cli`` and ``POST /vend`` on the Function URL (payload v2)."""

import base64
import json
import logging
import re
import time

from aws_gate_lambda import cli, session, vend
from aws_gate_lambda.session import GateError

logger = logging.getLogger("aws_gate")
logger.setLevel(logging.INFO)
# At DEBUG, botocore logs request and response bodies, which carry the narrowed creds.
for _name in ("boto3", "botocore", "urllib3"):
    logging.getLogger(_name).propagate = False

# The Function URL limit is 6 MB after the body is re-encoded inside the response envelope.
MAX_RESPONSE_BYTES = 5_900_000
VALUE_GLOBALS = {
    "--region",
    "--output",
    "--query",
    "--color",
    "--profile",
    "--endpoint-url",
    "--ca-bundle",
    "--cli-read-timeout",
    "--cli-connect-timeout",
}
_WORD = re.compile(r"[a-z0-9-]+")


def command_words(args: list[str]) -> list[str | None]:
    """Service and command for the audit log: the first two non-option args, sanitized."""
    words, skip = [], False
    for arg in args:
        if skip or arg.startswith("-"):
            # argparse accepts unambiguous prefixes (--reg for --region), so match those too.
            skip = not skip and "=" not in arg and any(g.startswith(arg) for g in VALUE_GLOBALS)
            continue
        words.append(arg if _WORD.fullmatch(arg) else "invalid")
        if len(words) == 2:
            break
    return words + [None] * (2 - len(words))


def _body(event: dict) -> dict:
    raw = event.get("body") or ""
    try:
        if event.get("isBase64Encoded"):
            raw = base64.b64decode(raw)
        body = json.loads(raw)
    except ValueError as e:
        raise GateError("GateBadRequest", "body must be JSON") from e
    if not isinstance(body, dict):
        raise GateError("GateBadRequest", "body must be a JSON object")
    return body


def _authenticate(event: dict, mode: str, log: dict) -> tuple[dict, int]:
    now = int(time.time())
    return session.authenticate(event.get("headers", {}).get("authorization"), mode, now, log), now


def _cli(event: dict, log: dict) -> dict:
    # Authenticate before reading the body: unauthenticated callers get 401, and the audit line
    # carries the token id even when the body is malformed.
    token, now = _authenticate(event, "proxy", log)
    args = cli.parse_args(_body(event))
    log["service"], log["command"] = command_words(args)
    creds = session.assume(session.assume_role_kwargs(token, "/cli", now))
    result = cli.run(args, creds, token["modes"])
    log["outcome"] = result["exit_code"]
    return result


def _vend(event: dict, log: dict) -> dict:
    token, now = _authenticate(event, "vend", log)
    creds = session.assume(session.assume_role_kwargs(token, "/vend", now))
    return vend.credential_process(creds)


ROUTES = {("POST", "/cli"): _cli, ("POST", "/vend"): _vend}


def _response(status: int, body: dict) -> dict:
    return {
        "statusCode": status,
        "headers": {"content-type": "application/json"},
        "body": json.dumps(body),
    }


def _error(e: GateError) -> dict:
    return _response(e.status, {"error": e.error, "message": e.message})


def handler(event, context=None):
    start = time.monotonic()
    http = event.get("requestContext", {}).get("http", {})
    log = {"token_id": None, "owner": None, "endpoint": event.get("rawPath")}
    try:
        route = ROUTES.get((http.get("method"), event.get("rawPath")))
        if not route:
            raise GateError("GateNotFound", "no such route; use POST /cli or POST /vend")
        response = _response(200, route(event, log))
        if len(json.dumps(response)) > MAX_RESPONSE_BYTES:
            raise GateError("GateResponseTooLarge", "the command's output is too large")
        log.setdefault("outcome", "ok")
    except GateError as e:
        response, log["outcome"] = _error(e), e.error
    except Exception:
        logger.exception("unexpected gate error")
        response = _error(GateError("GateInternal", "internal error"))
        log["outcome"] = "GateInternal"
    log["duration_ms"] = round((time.monotonic() - start) * 1000)
    logger.info(json.dumps(log))
    return response
