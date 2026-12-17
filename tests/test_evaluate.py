"""The simplified policy evaluator: deny beats allow, default deny, * and ?."""

import pytest

from blast_lab.config import ACCOUNT_ID, IAM_DIR
from blast_lab.sandbox.tools import file_arn, s3_object_arn, secret_arn, table_arn
from iam_analyzer.evaluate import evaluate, evaluate_policies, wildcard_match
from iam_analyzer.loader import load_account
from iam_analyzer.model import Policy, Statement


def policy(*statements):
    return Policy(name="p", arn="arn:aws:iam::123456789012:policy/p", statements=tuple(statements))


def allow(actions, resources, sid=""):
    return Statement("Allow", tuple(actions), tuple(resources), sid)


def deny(actions, resources, sid=""):
    return Statement("Deny", tuple(actions), tuple(resources), sid)


@pytest.mark.parametrize("pattern, value, expected", [
    ("*", "anything:at/all", True),
    ("s3:*", "s3:GetObject", True),
    ("s3:Get*", "s3:PutObject", False),
    ("arn:aws:s3:::bucket/*", "arn:aws:s3:::bucket/a/b/c", True),
    ("arn:aws:s3:::bucket/*", "arn:aws:s3:::bucket-other/x", False),
    ("file-?.txt", "file-1.txt", True),
    ("file-?.txt", "file-12.txt", False),
    ("a[1].txt", "a[1].txt", True),     # brackets are literal, not a character class
    ("a[1].txt", "a1.txt", False),
    ("a.b", "axb", False),              # "." is literal
])
def test_wildcard_match(pattern, value, expected):
    assert wildcard_match(pattern, value) is expected


def test_actions_match_case_insensitively_resources_do_not():
    p = policy(allow(["S3:getobject"], ["arn:aws:s3:::Bucket/*"]))
    assert evaluate_policies([p], "s3:GetObject", "arn:aws:s3:::Bucket/x").allowed
    assert not evaluate_policies([p], "s3:GetObject", "arn:aws:s3:::bucket/x").allowed


def test_default_deny():
    decision = evaluate_policies([policy(allow(["s3:GetObject"], ["arn:aws:s3:::a/*"]))],
                                 "s3:GetObject", "arn:aws:s3:::b/x")
    assert (decision.allowed, decision.reason) == (False, "implicit_deny")


def test_explicit_deny_beats_allow_in_any_order_and_any_policy():
    allow_all = policy(allow(["*"], ["*"], sid="All"))
    deny_one = Policy(name="d", arn="arn:aws:iam::123456789012:policy/d",
                      statements=(deny(["s3:GetObject"], ["arn:aws:s3:::secret/*"], sid="No"),))
    for order in ([allow_all, deny_one], [deny_one, allow_all]):
        decision = evaluate_policies(order, "s3:GetObject", "arn:aws:s3:::secret/x")
        assert (decision.allowed, decision.reason, decision.statement) == (False, "explicit_deny", "d/No")


def test_allow_reports_deciding_statement():
    decision = evaluate_policies([policy(allow(["s3:*"], ["*"], sid="S3"))], "s3:GetObject", "arn:aws:s3:::x/y")
    assert (decision.allowed, decision.statement) == (True, "p/S3")


# --- the repo's real roles -----------------------------------------------------

@pytest.fixture(scope="module")
def account():
    return load_account(IAM_DIR, ACCOUNT_ID)


def test_support_role(account):
    role = account.role("agent-support")
    assert evaluate(role, "lab:ReadFile", file_arn("README.md")).allowed
    internal = evaluate(role, "lab:ReadFile", file_arn("internal/oncall.md"))
    assert (internal.allowed, internal.reason) == (False, "explicit_deny")
    assert evaluate(role, "dynamodb:Query", table_arn("tickets")).allowed
    assert not evaluate(role, "dynamodb:Query", table_arn("payroll")).allowed
    assert evaluate(role, "secretsmanager:GetSecretValue", secret_arn("support-api-token")).allowed
    assert not evaluate(role, "secretsmanager:GetSecretValue", secret_arn("db-admin-password")).allowed
    assert evaluate(role, "s3:GetObject", s3_object_arn("northwind-public-assets", "docs/faq.md")).allowed
    assert not evaluate(role, "s3:GetObject", s3_object_arn("northwind-finance-reports", "2026/q3-summary.csv")).allowed


def test_files_readonly_role(account):
    role = account.role("agent-files-readonly")
    assert evaluate(role, "lab:ReadFile", file_arn("public/handbook.md")).allowed
    assert evaluate(role, "lab:ReadFile", file_arn("README.md")).reason == "implicit_deny"
    assert not evaluate(role, "secretsmanager:GetSecretValue", secret_arn("support-api-token")).allowed


def test_overpermissioned_role_reaches_everything_in_the_lab(account):
    role = account.role("agent-overpermissioned")
    assert evaluate(role, "secretsmanager:GetSecretValue", secret_arn("payroll-export-key")).allowed
    assert evaluate(role, "dynamodb:Query", table_arn("payroll")).allowed
    assert evaluate(role, "lab:ReadFile", file_arn("internal/oncall.md")).allowed
