import json
import time

import pytest

from aws_gate import admin, tokens

from .conftest import PREFIX

ROLE = f"{PREFIX}-exec-default"
EXEC_ROLES = (ROLE, f"{PREFIX}-exec-teamx")
REVOCATIONS = f"{PREFIX}-revocations"


def create(run_cli, policy_file, *extra):
    return run_cli(
        "create-token", "--owner", "bob", "--policy", policy_file(), "--expires", "2h", *extra
    )


def put_token(table, token_id, status="active", revoked_at=None, modes=("proxy",)):
    item = {
        "token_id": token_id,
        "owner": "bob",
        "secret_hash": "x",
        "policy": "{}",
        "modes": list(modes),
        "session_seconds": 3600,
        "expires_at": int(time.time()) + 86400,
        "status": status,
        "created_at": int(time.time()),
    }
    if revoked_at is not None:
        item["revoked_at"] = revoked_at
    table.put_item(Item=item)


def denied_ids(iam, role=ROLE):
    doc = iam.get_role_policy(RoleName=role, PolicyName=REVOCATIONS)["PolicyDocument"]
    doc = json.loads(doc) if isinstance(doc, str) else doc
    (statement,) = doc["Statement"]
    assert (statement["Effect"], statement["Action"], statement["Resource"]) == ("Deny", "*", "*")
    return statement["Condition"]["StringEquals"]["aws:SourceIdentity"]


# --- create-token ------------------------------------------------------------------------------


def test_create_token_writes_item_and_prints_token_once(run_cli, table, analyzer, policy_file):
    analyzer()
    before = int(time.time())
    out, err, code = create(run_cli, policy_file, "--modes", "proxy,vend")
    assert code == 0
    token_id, secret = tokens.parse(out.strip())
    assert secret not in err
    item = table.get_item(Key={"token_id": token_id})["Item"]
    assert tokens.verify(secret, item["secret_hash"])
    assert item["owner"] == "bob" and item["status"] == "active" and item["ceiling"] == "default"
    assert item["modes"] == ["proxy", "vend"] and item["session_seconds"] == 3600
    assert json.loads(item["policy"]) == json.loads(open(policy_file()).read())
    assert " " not in item["policy"]  # stored minified
    assert before + 7200 <= item["expires_at"] <= int(time.time()) + 7200


def test_create_token_defaults_to_proxy(run_cli, table, analyzer, policy_file):
    analyzer()
    out, _, _ = create(run_cli, policy_file)
    item = table.get_item(Key={"token_id": out.split(".")[0]})["Item"]
    assert item["modes"] == ["proxy"]


def test_create_token_on_an_iam_ceiling(run_cli, table, analyzer, policy_file):
    analyzer()
    out, err, code = create(run_cli, policy_file, "--ceiling", "teamx")
    assert code == 0
    assert table.get_item(Key={"token_id": out.split(".")[0]})["Item"]["ceiling"] == "teamx"
    assert f"/{PREFIX}/teamx/" in err and f":policy/{PREFIX}-ceiling-teamx" in err


def test_create_token_without_iam_says_nothing_of_paths(run_cli, table, analyzer, policy_file):
    analyzer()
    _, err, code = create(run_cli, policy_file)
    assert code == 0 and "IAM ceiling" not in err


@pytest.mark.parametrize("ceiling", ["nope", "Team/x"])
def test_create_token_unknown_ceiling(run_cli, table, analyzer, policy_file, ceiling):
    analyzer()
    _, err, code = create(run_cli, policy_file, "--ceiling", ceiling)
    assert code != 0 and "ceiling" in err and not table.scan()["Items"]


def test_policy_size_limit(run_cli, table, analyzer, policy_file):
    statement = {"Effect": "Allow", "Action": "ec2:StartInstances", "Resource": "*"}
    fixed = len(admin.minify({"Version": "2012-10-17", "Statement": [statement]}))
    # Pad the resource so the minified policy is exactly the limit, then one over.
    statement["Resource"] = "*" + "x" * (admin.MAX_SESSION_POLICY_CHARS - fixed)
    document = {"Version": "2012-10-17", "Statement": [statement]}
    assert len(admin.minify(document)) == admin.MAX_SESSION_POLICY_CHARS
    analyzer()
    assert (
        run_cli(
            "create-token", "--owner", "b", "--policy", policy_file(document), "--expires", "1d"
        )[2]
        == 0
    )
    statement["Resource"] += "x"
    _, err, code = run_cli(
        "create-token", "--owner", "b", "--policy", policy_file(document), "--expires", "1d"
    )
    assert code == 1 and "2048" in err


@pytest.mark.parametrize("seconds", ["1799", "3601"])
def test_session_seconds_bounds(run_cli, table, policy_file, seconds):
    _, err, code = create(run_cli, policy_file, "--session-seconds", seconds)
    assert code == 1 and "--session-seconds" in err


@pytest.mark.parametrize("seconds", ["1800", "3600"])
def test_session_seconds_edges_allowed(run_cli, table, analyzer, policy_file, seconds):
    analyzer()
    assert create(run_cli, policy_file, "--session-seconds", seconds)[2] == 0


def test_expires_required(run_cli, table, policy_file):
    _, err, code = run_cli("create-token", "--owner", "b", "--policy", policy_file())
    assert code == 2 and "--expires" in err


@pytest.mark.parametrize("value", ["yesterday", "0d", "2020-01-01"])
def test_expires_invalid_or_past(run_cli, table, policy_file, value):
    out, err, code = run_cli(
        "create-token", "--owner", "b", "--policy", policy_file(), "--expires", value
    )
    assert code == 1 and "--expires" in err and not out


def test_expires_too_far(run_cli, table, policy_file):
    out, err, code = run_cli(
        "create-token", "--owner", "b", "--policy", policy_file(), "--expires", "9999999d"
    )
    assert code == 1 and "too far" in err and not out
    assert table.scan()["Items"] == []


def test_empty_owner(run_cli, table, policy_file):
    _, err, code = run_cli(
        "create-token", "--owner", " ", "--policy", policy_file(), "--expires", "1d"
    )
    assert code == 2 and "--owner" in err


def test_vend_token_must_outlast_vend_minimum(run_cli, table, policy_file):
    out, err, code = run_cli(
        "create-token",
        "--owner",
        "b",
        "--policy",
        policy_file(),
        "--expires",
        "20m",
        "--modes",
        "vend",
    )
    assert code == 1 and "vend needs" in err and not out


def test_parse_expires():
    assert admin.parse_expires("30d", 1000) == 1000 + 30 * 86400
    assert admin.parse_expires("90m", 1000) == 1000 + 5400
    assert admin.parse_expires("2030-01-01", 1000) == 1893456000
    assert admin.parse_expires("2030-01-01T00:00:00+01:00", 1000) == 1893456000 - 3600


def test_bad_modes(run_cli, table, policy_file):
    _, err, code = create(run_cli, policy_file, "--modes", "proxy,console")
    assert code == 1 and "--modes" in err


def test_access_analyzer_error_refused(run_cli, table, analyzer, policy_file):
    finding = {
        "findingDetails": "bad action",
        "findingType": "ERROR",
        "issueCode": "INVALID_ACTION",
        "learnMoreLink": "https://example.com",
        "locations": [],
    }
    analyzer([finding])
    out, err, code = create(run_cli, policy_file)
    assert code == 1 and not out and "bad action" in err
    assert table.scan()["Items"] == []


def test_access_analyzer_warning_allowed(run_cli, table, analyzer, policy_file):
    finding = {
        "findingDetails": "consider narrowing",
        "findingType": "SECURITY_WARNING",
        "issueCode": "PASS_ROLE_WITH_STAR_IN_RESOURCE",
        "learnMoreLink": "https://example.com",
        "locations": [],
    }
    analyzer([finding])
    out, err, code = create(run_cli, policy_file)
    assert code == 0 and tokens.parse(out.strip()) and "consider narrowing" in err


# --- list / show -------------------------------------------------------------------------------


def test_list_and_show(run_cli, table, analyzer, policy_file):
    analyzer()
    token = create(run_cli, policy_file)[0].strip()
    token_id, secret = tokens.parse(token)
    put_token(table, "gk_old")  # issued before ceilings: no ceiling attribute
    out, _, code = run_cli("list")
    assert code == 0 and token_id in out and "bob" in out and secret not in out
    rows = {line.split()[0]: line.split()[2] for line in out.splitlines()}
    assert rows[token_id] == rows["gk_old"] == "default"
    out, err, code = run_cli("show", token)  # a full token is tolerated, its secret not echoed
    shown = json.loads(out)
    assert code == 0 and shown["token_id"] == token_id and "secret_hash" not in shown
    assert shown["policy"]["Statement"] and secret not in out + err


def test_show_unknown(run_cli, table):
    _, err, code = run_cli("show", "gk_nope")
    assert code == 1 and "no such token" in err


# --- revoke / revoke-all -----------------------------------------------------------------------


def test_revoke_rebuilds_policy(run_cli, table, iam):
    put_token(table, "gk_a")
    put_token(table, "gk_b", modes=["vend"])
    assert run_cli("revoke", "gk_a")[2] == 0
    item = table.get_item(Key={"token_id": "gk_a"})["Item"]
    assert item["status"] == "revoked" and item["revoked_at"] <= time.time()
    assert denied_ids(iam) == ["gk_a"]
    assert run_cli("revoke", "gk_b")[2] == 0
    assert denied_ids(iam) == ["gk_a", "gk_b"]


def test_revoke_again_only_rebuilds(run_cli, table, iam):
    put_token(table, "gk_a", status="revoked", revoked_at=int(time.time()) - 60)
    _, err, code = run_cli("revoke", "gk_a")
    assert code == 0 and "already revoked" in err
    assert table.get_item(Key={"token_id": "gk_a"})["Item"]["revoked_at"] < time.time() - 30
    assert denied_ids(iam) == ["gk_a"]


def test_revoke_unknown(run_cli, table, iam):
    _, err, code = run_cli("revoke", "gk_nope")
    assert code == 1 and "no such token" in err


def test_revoke_all(run_cli, table, iam):
    for token_id in ("gk_a", "gk_b"):
        put_token(table, token_id)
    put_token(table, "gk_old", status="revoked", revoked_at=int(time.time()) - 10)
    _, err, code = run_cli("revoke-all")
    assert code == 0 and "revoked 2" in err
    assert denied_ids(iam) == ["gk_a", "gk_b", "gk_old"]
    assert {i["status"] for i in table.scan()["Items"]} == {"revoked"}


def test_revoke_all_skips_expired_tokens(run_cli, table, iam):
    put_token(table, "gk_live")
    for i in range(450):  # enough to blow the budget if they were listed
        put_token(table, f"{tokens.PREFIX}{i:020d}")
        table.update_item(
            Key={"token_id": f"{tokens.PREFIX}{i:020d}"},
            UpdateExpression="SET expires_at = :e",
            ExpressionAttributeValues={":e": int(time.time()) - 60},
        )
    _, err, code = run_cli("revoke-all")
    assert code == 0 and "revoked 1" in err
    assert denied_ids(iam) == ["gk_live"]


def test_rebuild_drops_tokens_whose_sessions_ended(table, iam):
    now = int(time.time())
    put_token(table, "gk_a", status="revoked", revoked_at=now - 10)
    put_token(table, "gk_b", status="revoked", revoked_at=now - 10)
    for token_id, expires in (
        ("gk_a", now - admin.EXPIRY_TAIL),
        ("gk_b", now - admin.EXPIRY_TAIL - 1),
    ):
        table.update_item(
            Key={"token_id": token_id},
            UpdateExpression="SET expires_at = :e",
            ExpressionAttributeValues={":e": expires},
        )
    assert admin.rebuild_revocations(table, iam, PREFIX, now) == 1
    assert denied_ids(iam) == ["gk_a"]


def test_window_drops_old_entries(table, iam):
    now = 1_000_000
    put_token(table, "gk_in", status="revoked", revoked_at=now - admin.REVOCATION_WINDOW)
    put_token(table, "gk_out", status="revoked", revoked_at=now - admin.REVOCATION_WINDOW - 1)
    put_token(table, "gk_active")
    assert admin.rebuild_revocations(table, iam, PREFIX, now) == 1
    assert denied_ids(iam) == ["gk_in"]


def test_empty_list_deletes_policy(table, iam):
    put_token(table, "gk_a", status="revoked", revoked_at=1000)
    admin.rebuild_revocations(table, iam, PREFIX, 1000)
    assert iam.list_role_policies(RoleName=ROLE)["PolicyNames"] == [REVOCATIONS]
    assert admin.rebuild_revocations(table, iam, PREFIX, 1000 + admin.REVOCATION_WINDOW + 1) == 0
    assert iam.list_role_policies(RoleName=ROLE)["PolicyNames"] == []
    admin.rebuild_revocations(table, iam, PREFIX, 10**9)  # deleting again is fine


def test_rebuild_writes_every_exec_role_only(table, iam):
    put_token(table, "gk_a", status="revoked", revoked_at=1000)
    assert admin.rebuild_revocations(table, iam, PREFIX, 1000) == 1
    for role in EXEC_ROLES:
        assert denied_ids(iam, role) == ["gk_a"]
    for role in ("unrelated", f"{PREFIX}-exec-pathed"):
        assert iam.list_role_policies(RoleName=role)["PolicyNames"] == []
    admin.rebuild_revocations(table, iam, PREFIX, 10**9)
    for role in EXEC_ROLES:
        assert iam.list_role_policies(RoleName=role)["PolicyNames"] == []


def test_rebuild_without_exec_roles_fails(table, iam):
    with pytest.raises(admin.AdminError, match="no exec roles"):
        admin.rebuild_revocations(table, iam, "other", 1000)


def test_over_budget(table, iam):
    for i in range(450):  # ~26 chars per entry
        put_token(table, f"{tokens.PREFIX}{i:020d}", status="revoked", revoked_at=1000)
    with pytest.raises(admin.AdminError, match="inline budget"):
        admin.rebuild_revocations(table, iam, PREFIX, 1000)
    assert iam.list_role_policies(RoleName=ROLE)["PolicyNames"] == []
