"""Token format shared by the admin CLI, the gate and test fixtures.

Token = ``<token_id>.<secret>``: ``token_id`` is ``gk_`` plus 20 random ``[a-z0-9]`` (it becomes
the STS session name and SourceIdentity, so it must fit ``[\\w+=,.@-]{2,64}``) and the secret
is 64 hex characters (256 random bits, so an unsalted SHA-256 is enough).
"""

import hashlib
import hmac
import re
import secrets
import string

PREFIX = "gk_"
_ID_CHARS = string.ascii_lowercase + string.digits
_TOKEN = re.compile(rf"({PREFIX}[a-z0-9]{{20}})\.([0-9a-f]{{64}})")


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def generate() -> tuple[str, str, str]:
    """Return ``(token_id, token, secret_hash)``."""
    token_id = PREFIX + "".join(secrets.choice(_ID_CHARS) for _ in range(20))
    secret = secrets.token_hex(32)
    return token_id, f"{token_id}.{secret}", hash_secret(secret)


def parse(token: str) -> tuple[str, str] | None:
    """Return ``(token_id, secret)`` for a well-formed token, else ``None``."""
    match = _TOKEN.fullmatch(token)
    return (match[1], match[2]) if match else None


def verify(secret: str, secret_hash: str) -> bool:
    return hmac.compare_digest(hash_secret(secret), secret_hash)
