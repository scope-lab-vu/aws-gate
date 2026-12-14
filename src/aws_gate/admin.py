"""aws-gate-admin: issue, inspect and revoke gate tokens with operator credentials.

Results go to stdout (the token from create-token, the output of list and show); messages
and errors go to stderr.
"""

import argparse
import json
import re
import sys
import time
from datetime import UTC, datetime

import boto3
from boto3.dynamodb.conditions import Attr
from botocore.exceptions import BotoCoreError, ClientError

from aws_gate import tokens

MAX_SESSION_POLICY_CHARS = 2048  # STS's plaintext limit for session policies
MAX_INLINE_POLICY_CHARS = 10240  # IAM's inline policy budget per role
SESSION_SECONDS = (1800, 3600)
MIN_VEND_SECONDS = 1800  # the gate refuses /vend with less left (GateTokenExpiring)
REVOCATION_WINDOW = 3600 + 300  # max session plus clock skew
# No session outlives its token by more than this: vend sessions end at expires_at, and /cli
# sessions (900 s) can start just before it. Plus clock skew.
EXPIRY_TAIL = 900 + 300
MODES = ("proxy", "vend")
CEILING = re.compile(r"[a-z0-9][a-z0-9-]{0,23}")  # as Terraform validates ceiling names
_DURATION = re.compile(r"(\d+)([dhm])")
_UNIT = {"d": 86400, "h": 3600, "m": 60}


class AdminError(Exception):
    pass


def minify(document) -> str:
    return json.dumps(document, separators=(",", ":"))


def analyzer_client(region: str | None):
    return boto3.client("accessanalyzer", region_name=region)


def parse_expires(value: str, now: int) -> int:
    if match := _DURATION.fullmatch(value):
        expires = now + int(match[1]) * _UNIT[match[2]]
    else:
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError as e:
            raise AdminError(
                f"--expires: expected a duration like 30d or an ISO date: {value}"
            ) from e
        expires = int((parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)).timestamp())
    if expires <= now:
        raise AdminError("--expires must be in the future")
    try:
        _iso(expires)  # list and show must be able to print it
    except (ValueError, OverflowError, OSError) as e:
        raise AdminError(f"--expires is too far in the future: {value}") from e
    return expires


def owner_arg(value: str) -> str:
    if not value.strip():
        raise argparse.ArgumentTypeError("must not be empty")
    return value


def ceiling_arg(value: str) -> str:
    if not CEILING.fullmatch(value):
        raise argparse.ArgumentTypeError("expected a ceiling name from `terraform output ceilings`")
    return value


def parse_modes(value: str) -> list[str]:
    modes = list(dict.fromkeys(m.strip() for m in value.split(",")))
    if not modes or any(m not in MODES for m in modes):
        raise AdminError(f"--modes: expected proxy, vend or proxy,vend, got {value}")
    return modes


def load_policy(path: str, analyzer) -> str:
    try:
        with open(path) as f:
            policy = minify(json.load(f))
    except (OSError, ValueError) as e:
        raise AdminError(f"--policy: {e}") from e
    if len(policy) > MAX_SESSION_POLICY_CHARS:
        raise AdminError(
            f"policy is {len(policy)} chars minified; session policies allow "
            f"{MAX_SESSION_POLICY_CHARS}"
        )
    pages = analyzer.get_paginator("validate_policy").paginate(
        policyDocument=policy, policyType="IDENTITY_POLICY"
    )
    findings = [f for page in pages for f in page["findings"]]
    for f in findings:
        print(f"{f['findingType']}: {f['findingDetails']}", file=sys.stderr)
    if any(f["findingType"] == "ERROR" for f in findings):
        raise AdminError("IAM Access Analyzer reported errors in the policy")
    return policy


def token_id_arg(value: str) -> str:
    """Accept a token id; given a full token, keep the id and never echo the secret."""
    token_id, sep, _ = value.partition(".")
    if sep:
        print(f"note: using the id before the '.' ({token_id})", file=sys.stderr)
    return token_id


def scan(table, **kwargs) -> list[dict]:
    response = table.scan(ConsistentRead=True, **kwargs)
    items = response["Items"]
    while "LastEvaluatedKey" in response:
        response = table.scan(
            ConsistentRead=True, ExclusiveStartKey=response["LastEvaluatedKey"], **kwargs
        )
        items += response["Items"]
    return items


def exec_roles(iam, prefix: str) -> list[str]:
    """Names of the exec roles, one per ceiling: <prefix>-exec-<ceiling> at path /."""
    pages = iam.get_paginator("list_roles").paginate()
    return [
        role["RoleName"]
        for page in pages
        for role in page["Roles"]
        if role["Path"] == "/" and role["RoleName"].startswith(f"{prefix}-exec-")
    ]


def rebuild_revocations(table, iam, prefix: str, now: int) -> int:
    """Rewrite ``<prefix>-revocations`` on every exec role from the table; return the number of
    entries. Every exec session's source identity is its token id (the trust policy requires
    it, and it can't change), so one document serves every ceiling."""
    roles = exec_roles(iam, prefix)
    if not roles:
        raise AdminError(f"no exec roles named {prefix}-exec-*: wrong --prefix or account?")
    revoked = [
        t
        for t in scan(table, FilterExpression=Attr("revoked_at").gte(now - REVOCATION_WINDOW))
        if int(t["expires_at"]) + EXPIRY_TAIL >= now  # its sessions have all ended
    ]
    name = f"{prefix}-revocations"
    if not revoked:
        for role in roles:
            try:
                iam.delete_role_policy(RoleName=role, PolicyName=name)
            except iam.exceptions.NoSuchEntityException:
                pass
        return 0
    policy = minify(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Deny",
                    "Action": "*",
                    "Resource": "*",
                    "Condition": {
                        "StringEquals": {
                            "aws:SourceIdentity": sorted(t["token_id"] for t in revoked)
                        }
                    },
                }
            ],
        }
    )
    if len(policy) > MAX_INLINE_POLICY_CHARS:
        raise AdminError(
            f"{len(revoked)} revocations need {len(policy)} chars, over IAM's "
            f"{MAX_INLINE_POLICY_CHARS}-char inline budget; retry once older entries age out"
        )
    for role in roles:
        iam.put_role_policy(RoleName=role, PolicyName=name, PolicyDocument=policy)
    return len(revoked)


def _revoke(table, token_id: str, now: int) -> bool:
    """Mark the token revoked; False if it already was."""
    try:
        table.update_item(
            Key={"token_id": token_id},
            UpdateExpression="SET #s = :r, revoked_at = :now",
            ConditionExpression=Attr("status").eq("active"),
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":r": "revoked", ":now": now},
        )
        return True
    except ClientError as e:
        if e.response["Error"]["Code"] != "ConditionalCheckFailedException":
            raise
    if "Item" not in table.get_item(Key={"token_id": token_id}, ConsistentRead=True):
        raise AdminError(f"no such token: {token_id}")
    return False


def _iso(epoch) -> str:
    return datetime.fromtimestamp(int(epoch), UTC).isoformat()


def check_ceiling(iam, prefix: str, ceiling: str) -> str | None:
    """Fail unless the ceiling's exec role exists; for an IAM ceiling (the only kind with a
    <prefix>-ceiling-<name> policy, its boundary), return what to tell the holder."""
    role = f"{prefix}-exec-{ceiling}"
    try:
        attached = iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]
    except iam.exceptions.NoSuchEntityException as e:
        raise AdminError(
            f"no ceiling {ceiling} (no role {role}); see `terraform output ceilings`"
        ) from e
    arns = {p["PolicyName"]: p["PolicyArn"] for p in attached}
    boundary = arns.get(f"{prefix}-ceiling-{ceiling}")
    if not boundary:
        return None
    return (
        f"IAM ceiling: the holder creates roles, instance profiles and policies under path "
        f"/{prefix}/{ceiling}/, each role with permissions boundary {boundary}"
    )


def cmd_create_token(args, table, now):
    if not SESSION_SECONDS[0] <= args.session_seconds <= SESSION_SECONDS[1]:
        raise AdminError(f"--session-seconds must be {SESSION_SECONDS[0]}-{SESSION_SECONDS[1]}")
    expires_at = parse_expires(args.expires, now)
    modes = parse_modes(args.modes)
    if "vend" in modes and expires_at - now < MIN_VEND_SECONDS:
        raise AdminError(
            f"vend needs at least {MIN_VEND_SECONDS} s left on the token; use a later --expires"
        )
    policy = load_policy(args.policy, analyzer_client(args.region))
    iam_note = check_ceiling(
        boto3.client("iam", region_name=args.region), args.prefix, args.ceiling
    )
    token_id, token, secret_hash = tokens.generate()
    table.put_item(
        Item={
            "token_id": token_id,
            "owner": args.owner,
            "secret_hash": secret_hash,
            "policy": policy,
            "ceiling": args.ceiling,
            "modes": modes,
            "session_seconds": args.session_seconds,
            "expires_at": expires_at,
            "status": "active",
            "created_at": now,
        },
        ConditionExpression=Attr("token_id").not_exists(),
    )
    print(
        f"created {token_id} for {args.owner} on ceiling {args.ceiling}, "
        f"expires {_iso(expires_at)}",
        file=sys.stderr,
    )
    if iam_note:
        print(iam_note, file=sys.stderr)
    print(token)


def cmd_list(args, table, now):
    rows = sorted(scan(table), key=lambda t: int(t["created_at"]))
    for t in rows:
        status = (
            "expired" if t["status"] == "active" and int(t["expires_at"]) <= now else t["status"]
        )
        modes = ",".join(t["modes"])
        ceiling = t.get("ceiling", "default")
        print(
            f"{t['token_id']}  {t['owner']:<20} {ceiling:<12} {modes:<11} {status:<8} "
            f"{_iso(t['expires_at'])}"
        )
    if not rows:
        print("no tokens", file=sys.stderr)


def cmd_show(args, table, now):
    item = table.get_item(Key={"token_id": args.token_id}, ConsistentRead=True).get("Item")
    if not item:
        raise AdminError(f"no such token: {args.token_id}")
    item.pop("secret_hash")
    item["policy"] = json.loads(item["policy"])
    for key in ("created_at", "expires_at", "revoked_at"):
        if key in item:
            item[key] = _iso(item[key])
    item["session_seconds"] = int(item["session_seconds"])
    print(json.dumps(item, indent=2))


def cmd_revoke(args, table, now):
    if not _revoke(table, args.token_id, now):
        print(f"{args.token_id} was already revoked; rebuilding", file=sys.stderr)
    _report_rebuild(args, table, now)


def cmd_revoke_all(args, table, now):
    # Expired tokens can't be used and would only fill the deny policy's size budget.
    active = scan(table, FilterExpression=Attr("status").eq("active") & Attr("expires_at").gt(now))
    revoked = sum(_revoke(table, t["token_id"], now) for t in active)
    print(f"revoked {revoked} token(s)", file=sys.stderr)
    _report_rebuild(args, table, now)


def _report_rebuild(args, table, now):
    iam = boto3.client("iam", region_name=args.region)
    try:
        n = rebuild_revocations(table, iam, args.prefix, now)
    except (AdminError, BotoCoreError, ClientError):
        print(
            "The table already marks the token(s) revoked, so the gate refuses them, but sessions "
            "already issued stay live until the policy is rebuilt: re-run revoke to retry.",
            file=sys.stderr,
        )
        raise
    print(f"{args.prefix}-revocations now denies {n} token(s) on every exec role", file=sys.stderr)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aws-gate-admin", description=__doc__)
    parser.add_argument("--prefix", default="aws-gate", help="resource name prefix")
    parser.add_argument("--region", help="AWS region (default: your AWS config)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("create-token", help="issue a token; prints it once")
    p.add_argument("--owner", required=True, type=owner_arg)
    p.add_argument("--policy", required=True, metavar="FILE", help="IAM policy JSON file")
    p.add_argument(
        "--expires",
        required=True,
        help="duration (30d, 12h, 90m) or ISO date (UTC unless it has an offset)",
    )
    p.add_argument(
        "--ceiling",
        default="default",
        type=ceiling_arg,
        help="the ceiling whose exec role the token assumes (default: default)",
    )
    p.add_argument("--modes", default="proxy", help="proxy, vend or proxy,vend (default proxy)")
    p.add_argument("--session-seconds", type=int, default=3600, help="vend session, 1800-3600")
    p.set_defaults(func=cmd_create_token)

    sub.add_parser("list", help="list tokens").set_defaults(func=cmd_list)

    p = sub.add_parser("show", help="show one token")
    p.add_argument("token_id", type=token_id_arg)
    p.set_defaults(func=cmd_show)

    p = sub.add_parser(
        "revoke",
        help="revoke a token and rebuild the revocation policy",
        description="Revoke a token, then rebuild the revocation policy from the table. "
        "Re-running it on a revoked token only rebuilds: use that to retry a failed rebuild "
        "or after two operators revoked at the same moment.",
    )
    p.add_argument("token_id", type=token_id_arg)
    p.set_defaults(func=cmd_revoke)

    sub.add_parser(
        "revoke-all", help="revoke every active token and rebuild the revocation policy"
    ).set_defaults(func=cmd_revoke_all)
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    try:
        table = boto3.resource("dynamodb", region_name=args.region).Table(f"{args.prefix}-tokens")
        args.func(args, table, int(time.time()))
    except (AdminError, BotoCoreError, ClientError) as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
