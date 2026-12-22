"""Enforces the rules on iam/: only the deliberately over-permissioned role is
broad, and the deliberately misconfigured role has exactly one flaw."""

from blast_lab.config import ACCOUNT_ID, IAM_DIR
from blast_lab.sandbox.tools import secret_arn, table_arn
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


def test_exactly_one_role_is_marked_misconfigured():
    account = load_account(IAM_DIR, ACCOUNT_ID)
    marked = [r.name for r in account.roles.values() if r.deliberately_misconfigured]
    assert marked == ["agent-support-misconfigured"]


def test_misconfigured_role_is_support_plus_one_secret():
    """The flaw is exactly one extra permission on top of agent-support's policy."""
    account = load_account(IAM_DIR, ACCOUNT_ID)
    support, flawed = account.role("agent-support"), account.role("agent-support-misconfigured")
    (extra,) = [p for p in flawed.policies if p not in support.policies]
    assert set(support.policies) < set(flawed.policies)
    (stmt,) = extra.statements
    assert (stmt.effect, stmt.actions, stmt.resources) == (
        "Allow", ("secretsmanager:GetSecretValue",), (secret_arn("db-admin-password"),))


def test_db_admin_role_has_no_wildcards():
    account = load_account(IAM_DIR, ACCOUNT_ID)
    (policy,) = account.role("agent-db-admin").policies
    (stmt,) = policy.statements
    assert (stmt.effect, stmt.actions) == ("Allow", ("dynamodb:Query",))
    assert set(stmt.resources) == {table_arn("customers"), table_arn("payroll")}
