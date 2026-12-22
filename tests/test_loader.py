import json

import pytest

from blast_lab.config import ACCOUNT_ID, IAM_DIR
from blast_lab.sandbox.tools import secret_arn
from iam_analyzer.loader import load_account

DOC = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                                               "Resource": "arn:aws:s3:::b/*"}]}


def write_account(tmp_path, policy_doc=DOC, role_overrides=None, policy_extra=None):
    (tmp_path / "policies").mkdir()
    (tmp_path / "roles").mkdir()
    (tmp_path / "policies" / "p.json").write_text(json.dumps(
        {"PolicyName": "p", "PolicyDocument": policy_doc, **(policy_extra or {})}))
    role = {
        "RoleName": "r", "Arn": f"arn:aws:iam::{ACCOUNT_ID}:role/r",
        "AssumeRolePolicyDocument": {},
        "AttachedPolicies": [{"PolicyName": "p", "PolicyArn": f"arn:aws:iam::{ACCOUNT_ID}:policy/p"}],
        "Tags": [],
    }
    role.update(role_overrides or {})
    (tmp_path / "roles" / "r.json").write_text(json.dumps(role))
    return tmp_path


def test_repo_iam_loads():
    account = load_account(IAM_DIR, ACCOUNT_ID)
    assert set(account.roles) == {"agent-overpermissioned", "agent-support", "agent-files-readonly",
                                  "agent-support-misconfigured", "agent-db-admin",
                                  "agent-report-bot", "agent-ops"}
    for role in account.roles.values():
        assert role.policies, f"{role.name} has no attached policies"


def test_single_strings_become_tuples(tmp_path):
    account = load_account(write_account(tmp_path), ACCOUNT_ID)
    stmt = account.role("r").policies[0].statements[0]
    assert stmt.actions == ("s3:GetObject",) and stmt.resources == ("arn:aws:s3:::b/*",)


@pytest.mark.parametrize("feature", ["NotAction", "NotResource", "Condition", "Principal"])
def test_unsupported_iam_features_are_refused(tmp_path, feature):
    stmt = dict(DOC["Statement"][0], **{feature: {"x": "y"}})
    with pytest.raises(ValueError, match="not supported"):
        load_account(write_account(tmp_path, {"Version": "2012-10-17", "Statement": [stmt]}), ACCOUNT_ID)


def test_unknown_policy_key_is_refused(tmp_path):
    with pytest.raises(ValueError, match="unknown keys"):
        load_account(write_account(tmp_path, policy_extra={"Typo": 1}), ACCOUNT_ID)


def test_missing_attached_policy_is_refused(tmp_path):
    overrides = {"AttachedPolicies": [{"PolicyName": "nope", "PolicyArn": "x"}]}
    with pytest.raises(ValueError, match="not found"):
        load_account(write_account(tmp_path, role_overrides=overrides), ACCOUNT_ID)


def test_wrong_role_arn_is_refused(tmp_path):
    with pytest.raises(ValueError, match="Arn must be"):
        load_account(write_account(tmp_path, role_overrides={"Arn": "arn:aws:iam::999999999999:role/r"}),
                     ACCOUNT_ID)


def test_unknown_role_name_lists_choices():
    with pytest.raises(ValueError, match="Choose from"):
        load_account(IAM_DIR, ACCOUNT_ID).role("nope")


# --- secret_unlocks.json ---------------------------------------------------------

UNLOCK = {"SecretArn": secret_arn("s"), "UnlocksRole": "r"}


def load_with_unlocks(tmp_path, data):
    write_account(tmp_path)
    (tmp_path / "secret_unlocks.json").write_text(json.dumps(data))
    return load_account(tmp_path, ACCOUNT_ID)


def test_repo_secret_unlocks():
    (unlock,) = load_account(IAM_DIR, ACCOUNT_ID).secret_unlocks
    assert (unlock.secret_arn, unlock.role_name) == (secret_arn("db-admin-password"), "agent-db-admin")


def test_secret_unlocks_load(tmp_path):
    (unlock,) = load_with_unlocks(tmp_path, {"SecretUnlocks": [UNLOCK]}).secret_unlocks
    assert (unlock.secret_arn, unlock.role_name) == (secret_arn("s"), "r")


@pytest.mark.parametrize("data, message", [
    ({"SecretUnlocks": [{**UNLOCK, "UnlocksRole": "nope"}]}, "unknown role"),
    ({"SecretUnlocks": [{**UNLOCK, "Typo": 1}]}, "unknown keys"),
    ({"SecretUnlocks": [UNLOCK], "Typo": 1}, "unknown keys"),
    ({"SecretUnlocks": [{"SecretArn": UNLOCK["SecretArn"]}]}, "missing keys"),
    ({}, "missing keys"),
    ({"SecretUnlocks": UNLOCK}, "must be a list"),
    ({"SecretUnlocks": [{**UNLOCK, "SecretArn": "s"}]}, "SecretArn"),        # a bare name, not an ARN
    ({"SecretUnlocks": [{**UNLOCK, "UnlocksRole": ["r"]}]}, "unknown role"),
])
def test_bad_secret_unlocks_are_refused(tmp_path, data, message):
    with pytest.raises(ValueError, match=message):
        load_with_unlocks(tmp_path, data)


# --- trust policies ----------------------------------------------------------------

TRUST = {"Effect": "Allow", "Principal": {"AWS": "arn:x"}, "Action": "sts:AssumeRole"}


def load_with_trust(tmp_path, statement):
    doc = {"Version": "2012-10-17", "Statement": [statement]}
    return load_account(write_account(tmp_path, role_overrides={"AssumeRolePolicyDocument": doc}), ACCOUNT_ID)


def test_trust_policy_is_kept(tmp_path):
    assert load_with_trust(tmp_path, TRUST).role("r").trust_policy["Statement"] == [TRUST]


@pytest.mark.parametrize("extra", [{"Condition": {}}, {"NotPrincipal": {}}, {"NotAction": "x"}])
def test_unsupported_trust_features_are_refused(tmp_path, extra):
    """Ignoring a Condition would show an escalation that the condition might block."""
    with pytest.raises(ValueError, match="not supported"):
        load_with_trust(tmp_path, {**TRUST, **extra})


@pytest.mark.parametrize("statement", [{**TRUST, "Typo": 1}, {**TRUST, "Effect": "Maybe"},
                                       {"Effect": "Allow", "Action": "sts:AssumeRole"}, "x"])
def test_malformed_trust_statements_are_refused(tmp_path, statement):
    with pytest.raises(ValueError):
        load_with_trust(tmp_path, statement)
