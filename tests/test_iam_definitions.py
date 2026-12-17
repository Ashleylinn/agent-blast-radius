"""Enforces the rule: only the deliberately over-permissioned role is broad."""

from blast_lab.config import ACCOUNT_ID, IAM_DIR
from iam_analyzer.loader import load_account


def test_exactly_one_role_is_marked_overpermissioned():
    account = load_account(IAM_DIR, ACCOUNT_ID)
    marked = [r.name for r in account.roles.values() if r.deliberately_overpermissioned]
    assert marked == ["agent-overpermissioned"]


def test_every_other_role_is_least_privilege():
    """No wildcard in any action, and no Resource "*", outside the marked role."""
    account = load_account(IAM_DIR, ACCOUNT_ID)
    problems = []
    for role in account.roles.values():
        if role.deliberately_overpermissioned:
            continue
        for policy in role.policies:
            for stmt in policy.statements:
                if stmt.effect != "Allow":
                    continue
                problems += [f"{role.name}/{policy.name}: action {a!r}" for a in stmt.actions if "*" in a]
                problems += [f"{role.name}/{policy.name}: resource {r!r}" for r in stmt.resources if r == "*"]
    assert not problems, "Broad permissions outside the test role:\n" + "\n".join(problems)


def test_broad_policy_is_only_attached_to_the_marked_role():
    account = load_account(IAM_DIR, ACCOUNT_ID)
    holders = [r.name for r in account.roles.values()
               if any(p.name == "broad-lab-access-TESTONLY" for p in r.policies)]
    assert holders == ["agent-overpermissioned"]
