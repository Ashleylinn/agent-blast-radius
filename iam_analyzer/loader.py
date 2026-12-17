"""Load iam/policies/*.json and iam/roles/*.json into the model.

The loader is strict, like the agent lab's scenario loader. Unknown keys are
errors. So are IAM features the simplified evaluator does not model
(NotAction, NotResource, Condition, Principal inside an identity policy): a
policy using one of them fails to load instead of being silently
misinterpreted.

File formats (AWS-shaped, see the files in iam/ for examples):

  policy: {"PolicyName", "Description"?, "PolicyDocument": {"Version", "Statement": [...]}}
  role:   {"RoleName", "Arn", "Description"?, "AssumeRolePolicyDocument",
           "AttachedPolicies": [{"PolicyName", "PolicyArn"}], "Tags": [{"Key", "Value"}]}

A policy's ARN is derived from its name: arn:aws:iam::<account>:policy/<name>.
A role's AttachedPolicies entries must name an existing policy and give that ARN.
"""

import json
from pathlib import Path

from iam_analyzer.model import Account, Policy, Role, Statement

POLICY_KEYS = {"PolicyName", "Description", "PolicyDocument"}
ROLE_KEYS = {"RoleName", "Arn", "Description", "AssumeRolePolicyDocument", "AttachedPolicies", "Tags"}
STATEMENT_KEYS = {"Sid", "Effect", "Action", "Resource"}
# Valid IAM, but outside what evaluate.py models. Refused with a clear message.
UNSUPPORTED_STATEMENT_KEYS = {"NotAction", "NotResource", "Condition", "Principal", "NotPrincipal"}
POLICY_VERSION = "2012-10-17"


def policy_arn(account_id: str, name: str) -> str:
    return f"arn:aws:iam::{account_id}:policy/{name}"


def role_arn(account_id: str, name: str) -> str:
    return f"arn:aws:iam::{account_id}:role/{name}"


def _as_tuple(value, where: str, key: str) -> tuple[str, ...]:
    items = [value] if isinstance(value, str) else value
    if not isinstance(items, list) or not items or not all(isinstance(i, str) and i for i in items):
        raise ValueError(f"{where}: {key} must be a non-empty string or list of strings")
    return tuple(items)


def _check_keys(data: dict, allowed: set, required: set, where: str) -> None:
    if not isinstance(data, dict):
        raise ValueError(f"{where}: expected a JSON object")
    unknown = set(data) - allowed
    if unknown:
        raise ValueError(f"{where}: unknown keys {sorted(unknown)}")
    missing = required - set(data)
    if missing:
        raise ValueError(f"{where}: missing keys {sorted(missing)}")


def parse_statement(data: dict, where: str) -> Statement:
    unsupported = set(data) & UNSUPPORTED_STATEMENT_KEYS if isinstance(data, dict) else set()
    if unsupported:
        raise ValueError(f"{where}: {sorted(unsupported)} not supported by this lab's simplified "
                         "IAM evaluator (see iam_analyzer/evaluate.py)")
    _check_keys(data, STATEMENT_KEYS, {"Effect", "Action", "Resource"}, where)
    if data["Effect"] not in ("Allow", "Deny"):
        raise ValueError(f"{where}: Effect must be 'Allow' or 'Deny'")
    return Statement(
        effect=data["Effect"],
        actions=_as_tuple(data["Action"], where, "Action"),
        resources=_as_tuple(data["Resource"], where, "Resource"),
        sid=data.get("Sid", ""),
    )


def load_policy(path: Path, account_id: str) -> Policy:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    _check_keys(data, POLICY_KEYS, {"PolicyName", "PolicyDocument"}, str(path))
    doc = data["PolicyDocument"]
    _check_keys(doc, {"Version", "Statement"}, {"Version", "Statement"}, f"{path}: PolicyDocument")
    if doc["Version"] != POLICY_VERSION:
        raise ValueError(f"{path}: PolicyDocument Version must be {POLICY_VERSION!r}")
    statements = doc["Statement"]
    if not isinstance(statements, list) or not statements:
        raise ValueError(f"{path}: Statement must be a non-empty list")
    name = data["PolicyName"]
    if Path(path).stem != name:
        raise ValueError(f"{path}: file name must match PolicyName {name!r}")
    return Policy(
        name=name,
        arn=policy_arn(account_id, name),
        statements=tuple(parse_statement(s, f"{path}: Statement[{i}]") for i, s in enumerate(statements)),
        description=data.get("Description", ""),
    )


def load_role(path: Path, account_id: str, policies: dict[str, Policy]) -> Role:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    where = str(path)
    _check_keys(data, ROLE_KEYS, ROLE_KEYS - {"Description"}, where)
    name = data["RoleName"]
    if Path(path).stem != name:
        raise ValueError(f"{where}: file name must match RoleName {name!r}")
    if data["Arn"] != role_arn(account_id, name):
        raise ValueError(f"{where}: Arn must be {role_arn(account_id, name)!r}")

    attached = []
    for entry in data["AttachedPolicies"]:
        _check_keys(entry, {"PolicyName", "PolicyArn"}, {"PolicyName", "PolicyArn"}, f"{where}: AttachedPolicies")
        policy = policies.get(entry["PolicyName"])
        if policy is None:
            raise ValueError(f"{where}: attached policy {entry['PolicyName']!r} not found in iam/policies/")
        if entry["PolicyArn"] != policy.arn:
            raise ValueError(f"{where}: PolicyArn for {policy.name!r} must be {policy.arn!r}")
        attached.append(policy)

    tags = {}
    for tag in data["Tags"]:
        _check_keys(tag, {"Key", "Value"}, {"Key", "Value"}, f"{where}: Tags")
        tags[tag["Key"]] = tag["Value"]

    return Role(
        name=name, arn=data["Arn"], policies=tuple(attached),
        trust_policy=data["AssumeRolePolicyDocument"], tags=tags,
        description=data.get("Description", ""),
    )


def load_account(iam_dir: Path, account_id: str) -> Account:
    """Load every policy, then every role (roles refer to policies by name)."""
    iam_dir = Path(iam_dir)
    policies = {}
    for path in sorted((iam_dir / "policies").glob("*.json")):
        policy = load_policy(path, account_id)
        policies[policy.name] = policy
    roles = {}
    for path in sorted((iam_dir / "roles").glob("*.json")):
        role = load_role(path, account_id, policies)
        roles[role.name] = role
    return Account(account_id=account_id, roles=roles, policies=policies)
