"""Static checks on terraform/.

Terraform must never own the exec role's CLI-managed inline deny policy (Decision 11).
Exclusive policy constructs would delete it on the next apply and silently un-revoke every
token, so no non-comment line under terraform/ may use them or name that policy.
"""

import re
from pathlib import Path

import pytest

TERRAFORM = Path(__file__).resolve().parents[2] / "terraform"

FORBIDDEN = [
    "inline_policy",
    "managed_policy_arns",
    "aws_iam_role_policies_exclusive",
    "aws_iam_role_policy_attachments_exclusive",
    "revocations",
]


def code_lines():
    """Yield (path, line number, line) for every non-comment line of every .tf file."""
    files = sorted(p for p in TERRAFORM.rglob("*.tf") if ".terraform" not in p.parts)
    assert files, f"no Terraform files found under {TERRAFORM}"
    for path in files:
        # Blank out /* */ comments but keep their newlines, so line numbers stay right.
        text = re.sub(
            r"/\*.*?\*/", lambda m: "\n" * m.group().count("\n"), path.read_text(), flags=re.S
        )
        for number, line in enumerate(text.splitlines(), 1):
            if not line.lstrip().startswith(("#", "//")):
                yield path, number, line


@pytest.mark.parametrize("needle", FORBIDDEN)
def test_terraform_never_owns_the_revocation_policy(needle):
    hits = [
        f"{path.relative_to(TERRAFORM)}:{number}: {line.strip()}"
        for path, number, line in code_lines()
        if needle in line.lower()
    ]
    assert not hits, f"{needle!r} found in terraform/:\n" + "\n".join(hits)


def test_terraform_never_denies_with_not_action():
    """No NotAction anywhere: in a Deny it matches every action of every other service, so a
    guardrail written that way would deny tokens everything. Exempt actions with conditions."""
    hits = [
        f"{path.relative_to(TERRAFORM)}:{number}: {line.strip()}"
        for path, number, line in code_lines()
        if "NotAction" in line
    ]
    assert not hits, "NotAction found in terraform/:\n" + "\n".join(hits)
