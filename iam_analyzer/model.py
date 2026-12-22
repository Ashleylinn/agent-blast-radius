"""The IAM data model: what a role and its policies look like once loaded.

These mirror the JSON files in iam/ closely (same names, AWS spelling turned
into Python attributes). They hold data only; the decision logic is in
evaluate.py (one request) and graph.py (reach and escalation).
"""

from dataclasses import dataclass, field
from typing import Literal

DELIBERATELY_OVERPERMISSIONED_TAG = "lab:deliberately-overpermissioned"
DELIBERATELY_MISCONFIGURED_TAG = "lab:deliberately-misconfigured"


@dataclass(frozen=True)
class Statement:
    """One identity-policy statement. Action and Resource are always lists
    after loading, even if the JSON used a single string."""

    effect: Literal["Allow", "Deny"]
    actions: tuple[str, ...]
    resources: tuple[str, ...]
    sid: str = ""


@dataclass(frozen=True)
class Policy:
    name: str
    arn: str
    statements: tuple[Statement, ...]
    description: str = ""


@dataclass(frozen=True)
class Role:
    name: str
    arn: str
    policies: tuple[Policy, ...]          # attached policies, resolved from iam/policies/
    trust_policy: dict = field(default_factory=dict, compare=False)  # who may assume it; raw JSON, read by graph.py
    tags: dict[str, str] = field(default_factory=dict, compare=False)
    description: str = ""

    @property
    def deliberately_overpermissioned(self) -> bool:
        return self.tags.get(DELIBERATELY_OVERPERMISSIONED_TAG) == "true"

    @property
    def deliberately_misconfigured(self) -> bool:
        return self.tags.get(DELIBERATELY_MISCONFIGURED_TAG) == "true"


@dataclass(frozen=True)
class SecretUnlock:
    """Whoever can read this secret can act as this role (iam/secret_unlocks.json)."""

    secret_arn: str
    role_name: str

    @property
    def secret_name(self) -> str:
        return self.secret_arn.split(":secret:", 1)[1]


@dataclass(frozen=True)
class Account:
    """Everything defined in iam/: roles, policies and secret unlocks."""

    account_id: str
    roles: dict[str, Role]
    policies: dict[str, Policy]
    secret_unlocks: tuple[SecretUnlock, ...] = ()

    def role(self, name: str) -> Role:
        try:
            return self.roles[name]
        except KeyError:
            raise ValueError(f"Unknown role {name!r}. Choose from {sorted(self.roles)}.") from None
