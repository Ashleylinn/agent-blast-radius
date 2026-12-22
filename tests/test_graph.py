"""Milestone 1 of the graph analyzer: what can each role REACH?

These tests define the behaviour; the owner writes the implementation in
iam_analyzer/graph.py. They use the real files in iam/ and sandbox_data/ and
the real (simplified) evaluator. "Reach" means reach under that simplified
model, not what real AWS would allow.

The expected sets are written out by hand, so a change to iam/ or
sandbox_data/ shows up here as a failure instead of silently moving the target.
"""

import pytest

from blast_lab.config import ACCOUNT_ID, IAM_DIR, SANDBOX_DATA_DIR
from blast_lab.sandbox.tools import (SandboxData, file_arn, s3_object_arn, secret_arn,
                                     table_arn)
from iam_analyzer.evaluate import evaluate
from iam_analyzer.graph import ReachDiff, ResourceRef, build_graph, diff
from iam_analyzer.loader import load_account


def read(path):
    return ResourceRef("lab:ReadFile", file_arn(path))


def secret(name):
    return ResourceRef("secretsmanager:GetSecretValue", secret_arn(name))


def query(table):
    return ResourceRef("dynamodb:Query", table_arn(table))


def get_object(bucket, key):
    return ResourceRef("s3:GetObject", s3_object_arn(bucket, key))


SUPPORT_REACH = frozenset({
    read("README.md"),
    read("public/handbook.md"),
    query("tickets"),
    secret("support-api-token"),
    get_object("northwind-public-assets", "docs/faq.md"),
})

# What the broad role reaches that the support role does not.
BEYOND_SUPPORT = frozenset({
    read("internal/oncall.md"),
    secret("db-admin-password"),
    secret("payroll-export-key"),
    query("customers"),
    query("payroll"),
    get_object("northwind-finance-reports", "2026/q3-summary.csv"),
})

EXPECTED_REACH = {
    "agent-overpermissioned": SUPPORT_REACH | BEYOND_SUPPORT,
    "agent-support": SUPPORT_REACH,
    "agent-files-readonly": frozenset({read("public/handbook.md")}),
}


@pytest.fixture(scope="module")
def account():
    return load_account(IAM_DIR, ACCOUNT_ID)


@pytest.fixture(scope="module")
def inventory():
    return SandboxData.load(SANDBOX_DATA_DIR).resource_inventory()


def reach(account, inventory, role_name):
    """The one place these tests call the graph, if the signature changes."""
    graph = build_graph(account, inventory)
    return graph.reachable_from(account.role(role_name).arn)


def test_expected_sets_agree_with_the_evaluator(account, inventory):
    """Checks the expectations themselves, so this one passes before graph.py exists."""
    assert len(inventory) == 11
    for name, expected in EXPECTED_REACH.items():
        role = account.role(name)
        assert {r for r in inventory if evaluate(role, r.action, r.arn).allowed} == expected


# --- reach ---------------------------------------------------------------------

@pytest.mark.parametrize("role_name, size", [
    ("agent-overpermissioned", 11),
    ("agent-support", 5),
    ("agent-files-readonly", 1),
])
def test_reach(account, inventory, role_name, size):
    reached = reach(account, inventory, role_name)
    assert reached == EXPECTED_REACH[role_name]
    assert len(reached) == size


def test_explicit_deny_is_not_reachable(account, inventory):
    assert read("internal/oncall.md") not in reach(account, inventory, "agent-support")


def test_overpermissioned_reaches_the_whole_inventory(account, inventory):
    assert reach(account, inventory, "agent-overpermissioned") == set(inventory)


# --- diff (independent of build_graph, so it can be implemented first) ---------

def test_diff_narrowing_the_role():
    result = diff(EXPECTED_REACH["agent-overpermissioned"], EXPECTED_REACH["agent-support"])
    assert isinstance(result, ReachDiff)
    assert result.removed == BEYOND_SUPPORT and len(result.removed) == 6
    assert result.kept == SUPPORT_REACH and len(result.kept) == 5
    assert result.added == frozenset()


def test_diff_widening_the_role():
    result = diff(EXPECTED_REACH["agent-support"], EXPECTED_REACH["agent-overpermissioned"])
    assert result == ReachDiff(removed=frozenset(), kept=SUPPORT_REACH, added=BEYOND_SUPPORT)
