"""Is this role allowed to do ACTION on RESOURCE? A simplified IAM check.

IMPORTANT: this is a SIMPLIFIED MODEL of AWS IAM. It covers only the cases
this lab uses. It is NOT full IAM semantics, and a result from it says
nothing reliable about how real AWS would decide the same request.

What it models:
  * Explicit deny beats allow. If any matching statement has Effect "Deny",
    the request is denied, whatever else allows it.
  * Default deny. A request no statement allows is denied ("implicit deny").
  * Wildcards in Action and Resource: "*" matches any run of characters
    (including none, and including ":" and "/"), "?" matches exactly one.
    Actions match case-insensitively (as in AWS); resources case-sensitively.
  * Identity policies attached to the role only.

What it does NOT model (any of these can change a real AWS decision):
  * Condition blocks (no request context: no source IP, MFA, tags, time, ...)
  * NotAction, NotResource, NotPrincipal
  * Resource-based policies (S3 bucket policies, secret policies, KMS key
    policies, ...)
  * Permissions boundaries, session policies, SCPs and RCPs
  * Trust policies / role assumption (stored on Role, never evaluated here)
  * Policy variables like ${aws:username}, and real ARN formats in every
    detail (e.g. the random suffix on Secrets Manager ARNs)

The loader (loader.py) refuses policies that use NotAction, NotResource,
Condition or Principal, so an unsupported feature fails loudly at load time
instead of being silently ignored here.
"""

import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Literal

from iam_analyzer.model import Role

Reason = Literal["explicit_deny", "allow", "implicit_deny"]


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: Reason
    statement: str = ""   # "<policy name>/<sid or statement index>" that decided it, if any


@lru_cache(maxsize=1024)
def _pattern(wildcard: str, case_sensitive: bool) -> re.Pattern:
    """Turn an IAM wildcard string into a regex. Only * and ? are special;
    everything else (including [ ] . +) is matched literally."""
    regex = "".join(".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in wildcard)
    return re.compile(regex, 0 if case_sensitive else re.IGNORECASE | re.DOTALL)


def wildcard_match(wildcard: str, value: str, *, case_sensitive: bool = True) -> bool:
    return _pattern(wildcard, case_sensitive).fullmatch(value) is not None


def evaluate_policies(policies, action: str, resource: str) -> Decision:
    """Evaluate one request against a set of identity policies."""
    allow_by = ""
    for policy in policies:
        for index, stmt in enumerate(policy.statements):
            if not any(wildcard_match(a, action, case_sensitive=False) for a in stmt.actions):
                continue
            if not any(wildcard_match(r, resource) for r in stmt.resources):
                continue
            label = f"{policy.name}/{stmt.sid or index}"
            if stmt.effect == "Deny":
                return Decision(False, "explicit_deny", label)   # deny wins immediately
            allow_by = allow_by or label
    if allow_by:
        return Decision(True, "allow", allow_by)
    return Decision(False, "implicit_deny")


def evaluate(role: Role, action: str, resource: str) -> Decision:
    """Evaluate one request against every policy attached to the role."""
    return evaluate_policies(role.policies, action, resource)


def is_allowed(role: Role, action: str, resource: str) -> bool:
    return evaluate(role, action, resource).allowed


__all__ = ["Decision", "evaluate", "evaluate_policies", "is_allowed", "wildcard_match"]
