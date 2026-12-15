"""Runner session (run explicitly: ``pytest tests/runner``).

awscli aliases ``import botocore`` to its bundled copy for the whole process, so this session
must never share a process with boto3 or the real botocore. A session-wide moto server stands
in for AWS; production never sets ``AWS_ENDPOINT_URL``.
"""

import sys

for _name in ("botocore", "boto3"):
    if _name in sys.modules:
        raise RuntimeError(
            f"real {_name} is imported before awscli; run this session on its own: "
            "pytest tests/runner"
        )

import json
import os
import socket
import subprocess
import time

import pytest

_port = socket.socket()
_port.bind(("127.0.0.1", 0))
PORT = _port.getsockname()[1]
_port.close()

os.environ.update(
    AWS_DEFAULT_REGION="us-east-1",
    AWS_REGION="us-east-1",
    AWS_ENDPOINT_URL=f"http://127.0.0.1:{PORT}",
    # The runner's own role creds; requests must never use them.
    AWS_ACCESS_KEY_ID="RUNNERROLEKEY",
    AWS_SECRET_ACCESS_KEY="runner-role-secret",
    AWS_SESSION_TOKEN="runner-role-token",
)

from aws_gate_lambda import runner

BASE = {"AccessKeyId": "AKIDBASE", "SecretAccessKey": "base-secret", "SessionToken": "base-tok"}


class Audit:
    """Records file opens outside Python's own trees, process spawns and socket connects."""

    SPAWN = ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.fork", "pty.spawn")

    def __init__(self):
        self.active = False
        self.events = []
        # Python's own trees, plus the runner's source (read when a traceback is formatted).
        # Both spellings of each: some installs (e.g. Homebrew) report symlinked prefixes but
        # open modules through their resolved paths.
        roots = (sys.prefix, sys.base_prefix, sys.exec_prefix, os.path.dirname(runner.__file__))
        self.allowed = tuple({p for r in roots for p in (r, os.path.realpath(r))})
        sys.addaudithook(self.hook)

    def hook(self, event, args):
        if not self.active:
            return
        if event == "open":
            path = str(args[0])
            # pytest's log capture formats awscli's debug tracebacks; linecache then probes
            # "<unknown>" and the runner's source. Production has no handler on that logger.
            if isinstance(args[0], int) or path == "<unknown>" or path.startswith(self.allowed):
                return
            self.events.append(("open", path))
        elif event in self.SPAWN:
            self.events.append(("spawn", event))
        elif event == "socket.connect":
            self.events.append(("connect", args[1]))


AUDIT = Audit()


@pytest.fixture(scope="session", autouse=True)
def moto_server():
    proc = subprocess.Popen(
        [sys.executable, "-m", "moto.server", "-p", str(PORT)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + 30
    while True:
        try:
            socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
            break
        except OSError:
            if time.monotonic() > deadline or proc.poll() is not None:
                proc.kill()
                raise RuntimeError("moto server did not start") from None
            time.sleep(0.1)
    yield
    proc.terminate()
    proc.wait(timeout=10)


@pytest.fixture()
def run():
    """``run(*args, creds=BASE)`` calls the runner handler under the audit hook."""

    def _run(*args, creds=BASE):
        AUDIT.events.clear()
        AUDIT.active = True
        try:
            return runner.handler({"args": list(args), "credentials": creds})
        finally:
            AUDIT.active = False

    return _run


@pytest.fixture()
def audit():
    return AUDIT


@pytest.fixture(scope="session")
def instances():
    """Three instances from three run-instances calls, so pagination spans reservations."""
    ids = []
    for _ in range(3):
        r = runner.handler(
            {
                "args": ["ec2", "run-instances", "--image-id", "ami-12c6146b"],
                "credentials": BASE,
            }
        )
        assert r["exit_code"] == 0, r["stderr"]
        ids.append(json.loads(r["stdout"])["Instances"][0]["InstanceId"])
    return ids


@pytest.fixture(scope="session")
def token_creds():
    """Two tokens' assumed-role creds, as the gate would pass them."""
    creds = {}
    for name in ("gk_tokenaaaaaaaaaaaaaaaaa", "gk_tokenbbbbbbbbbbbbbbbbb"):
        args = [
            "sts",
            "assume-role",
            "--role-arn",
            "arn:aws:iam::123456789012:role/aws-gate-exec-default",
        ]
        r = runner.handler({"args": [*args, "--role-session-name", name], "credentials": BASE})
        assert r["exit_code"] == 0, r["stderr"]
        c = json.loads(r["stdout"])["Credentials"]
        creds[name] = {k: c[k] for k in ("AccessKeyId", "SecretAccessKey", "SessionToken")}
    return creds
