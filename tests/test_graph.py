"""The graph analyzer: what can each role REACH, directly and by escalation?

These tests define the behaviour of iam_analyzer/graph.py. Apart from a few
synthetic accounts, they use the real files in iam/ and sandbox_data/ and the
real (simplified) evaluator. "Reach" means reach under that simplified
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
from iam_analyzer.model import Account, Policy, Role, SecretUnlock, Statement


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
    """Checks the expectations themselves, without using graph.py."""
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


# --- escalation: "secret unlocks role" -------------------------------------------

DB_ADMIN_REACH = frozenset({query("customers"), query("payroll")})
MISCONFIGURED_DIRECT = SUPPORT_REACH | {secret("db-admin-password")}

REACH_WITHOUT_ESCALATION = {
    **EXPECTED_REACH,
    "agent-db-admin": DB_ADMIN_REACH,
    "agent-support-misconfigured": MISCONFIGURED_DIRECT,
}
REACH_WITH_ESCALATION = {
    **REACH_WITHOUT_ESCALATION,
    "agent-support-misconfigured": MISCONFIGURED_DIRECT | DB_ADMIN_REACH,
}


def escalation_edges(graph):
    return {e for e in graph.edges if e.target.kind == "principal"}


@pytest.mark.parametrize("role_name, without, with_escalation", [
    ("agent-support-misconfigured", 6, 8),
    ("agent-db-admin", 2, 2),
    ("agent-support", 5, 5),
    ("agent-files-readonly", 1, 1),
    ("agent-overpermissioned", 11, 11),
])
def test_reach_with_and_without_escalation(account, inventory, role_name, without, with_escalation):
    arn = account.role(role_name).arn
    direct = build_graph(account, inventory, escalation=False).reachable_from(arn)
    full = build_graph(account, inventory).reachable_from(arn)
    assert direct == REACH_WITHOUT_ESCALATION[role_name] and len(direct) == without
    assert full == REACH_WITH_ESCALATION[role_name] and len(full) == with_escalation


def test_only_roles_that_can_read_the_secret_get_an_escalation_edge(account, inventory):
    """agent-support, agent-files-readonly and agent-db-admin cannot read it."""
    edges = escalation_edges(build_graph(account, inventory))
    assert {e.source.arn for e in edges} == {
        account.role("agent-support-misconfigured").arn, account.role("agent-overpermissioned").arn}
    assert {e.target.arn for e in edges} == {account.role("agent-db-admin").arn}


def test_escalation_edge_says_which_secret_caused_it(account, inventory):
    edges = escalation_edges(build_graph(account, inventory))
    assert {e.via for e in edges} == {"secret:db-admin-password"}
    assert {e.action for e in edges} == {"secretsmanager:GetSecretValue"}


def test_no_escalation_means_no_principal_edges(account, inventory):
    assert escalation_edges(build_graph(account, inventory, escalation=False)) == set()


def test_unlock_steps_name_the_edge_behind_extra_reach(account, inventory):
    graph = build_graph(account, inventory)
    arn = account.role("agent-support-misconfigured").arn
    (step,) = graph.unlock_steps(arn, query("payroll"))
    assert (step.via, step.target.arn) == ("secret:db-admin-password", account.role("agent-db-admin").arn)
    assert graph.unlock_steps(arn, query("tickets")) == set()    # direct, so no secret was needed


def test_every_unlock_secret_exists_in_the_sandbox(account, inventory):
    """A typo in secret_unlocks.json would otherwise just never match, silently."""
    assert account.secret_unlocks
    for unlock in account.secret_unlocks:
        assert ResourceRef("secretsmanager:GetSecretValue", unlock.secret_arn) in inventory


def make_account(roles, unlocks):
    """Synthetic account. roles: {name: [Statement, ...]}, unlocks: {secret name: role name}."""
    built = {name: Role(name, f"arn:aws:iam::{ACCOUNT_ID}:role/{name}",
                        (Policy(f"{name}-policy", "", tuple(statements)),))
             for name, statements in roles.items()}
    return Account(ACCOUNT_ID, built, {}, tuple(SecretUnlock(secret_arn(s), r) for s, r in unlocks.items()))


def allow(ref):
    return Statement("Allow", (ref.action,), (ref.arn,))


def test_escalation_chains_and_cycles():
    """a -> b -> c -> a: a reaches what c reaches, and the loop still terminates."""
    refs = [secret("to-b"), secret("to-c"), secret("to-a"), query("t")]
    acct = make_account(
        {"a": [allow(refs[0])], "b": [allow(refs[1])], "c": [allow(refs[2]), allow(refs[3])]},
        {"to-b": "b", "to-c": "c", "to-a": "a"})
    assert build_graph(acct, refs).reachable_from(acct.role("a").arn) == set(refs)
    assert build_graph(acct, refs, escalation=False).reachable_from(acct.role("a").arn) == {refs[0]}


def test_explicit_deny_on_the_secret_blocks_escalation():
    key = secret("to-b")
    acct = make_account({"a": [allow(key), Statement("Deny", ("*",), (key.arn,))], "b": [allow(query("t"))]},
                        {"to-b": "b"})
    graph = build_graph(acct, [key, query("t")])
    assert escalation_edges(graph) == set()
    assert graph.reachable_from(acct.role("a").arn) == set()


# --- paths_to: one shortest path, step by step -----------------------------------

def steps(path):
    """(from, to, via) per step, with short names, so expected paths are easy to read."""
    short = lambda node: node.arn.split(":", 5)[5].removeprefix("role/")
    return [(short(e.source), short(e.target), e.via) for e in path]


def test_path_direct_access(account, inventory):
    graph = build_graph(account, inventory)
    path = graph.paths_to(account.role("agent-support").arn, query("tickets"))
    assert steps(path) == [("agent-support", "table/tickets", "support-agent-access/QueryTicketsOnly")]


def test_path_one_escalation_hop(account, inventory):
    graph = build_graph(account, inventory)
    path = graph.paths_to(account.role("agent-support-misconfigured").arn, query("payroll"))
    assert steps(path) == [
        ("agent-support-misconfigured", "agent-db-admin", "secret:db-admin-password"),
        ("agent-db-admin", "table/payroll", "db-admin-access/QueryCustomersAndPayroll"),
    ]


def test_path_unreachable(account, inventory):
    graph = build_graph(account, inventory)
    assert graph.paths_to(account.role("agent-support").arn, query("payroll")) == []


def test_path_with_escalation_off(account, inventory):
    graph = build_graph(account, inventory, escalation=False)
    arn = account.role("agent-support-misconfigured").arn
    assert graph.paths_to(arn, query("payroll")) == []
    assert len(graph.paths_to(arn, query("tickets"))) == 1     # direct access is unaffected


def test_path_cycle():
    """a unlocks b and b unlocks a. Only b can query t; nobody can query u."""
    to_a, to_b, t, u = secret("to-a"), secret("to-b"), query("t"), query("u")
    acct = make_account({"a": [allow(to_b)], "b": [allow(to_a), allow(t)]}, {"to-b": "b", "to-a": "a"})
    graph = build_graph(acct, [to_a, to_b, t, u])
    a = acct.role("a").arn
    assert steps(graph.paths_to(a, t)) == [("a", "b", "secret:to-b"), ("b", "table/t", "b-policy/1")]
    assert graph.paths_to(a, u) == []       # must stop, not walk a -> b -> a forever


def test_path_is_the_shortest():
    """a -> b -> c -> t and a -> d -> t both work; the second is shorter."""
    to_b, to_c, to_d, t = secret("to-b"), secret("to-c"), secret("to-d"), query("t")
    acct = make_account({"a": [allow(to_b), allow(to_d)], "b": [allow(to_c)], "c": [allow(t)], "d": [allow(t)]},
                        {"to-b": "b", "to-c": "c", "to-d": "d"})
    path = build_graph(acct, [to_b, to_c, to_d, t]).paths_to(acct.role("a").arn, t)
    assert steps(path) == [("a", "d", "secret:to-d"), ("d", "table/t", "d-policy/0")]


def test_path_tells_actions_on_the_same_resource_apart():
    read_t, write_t = query("t"), ResourceRef("dynamodb:PutItem", table_arn("t"))
    acct = make_account({"a": [allow(read_t)]}, {})
    graph = build_graph(acct, [read_t, write_t])
    assert len(graph.paths_to(acct.role("a").arn, read_t)) == 1
    assert graph.paths_to(acct.role("a").arn, write_t) == []


@pytest.mark.parametrize("escalation", [True, False])
def test_a_path_exists_exactly_when_the_resource_is_reachable(account, inventory, escalation):
    graph = build_graph(account, inventory, escalation=escalation)
    for role in account.roles.values():
        assert {r for r in inventory if graph.paths_to(role.arn, r)} == graph.reachable_from(role.arn)
