"""Reachability graph: INTERFACES ONLY. Nothing here is implemented yet.

The idea (to be designed by the project owner):

  * Nodes are principals (roles) and resources (files, secrets, tables, S3
    objects, ... as ARNs; see blast_lab.sandbox.tools.SandboxData.resource_inventory).
  * An edge principal -> resource means "this principal can perform ACTION on
    this resource" according to iam_analyzer.evaluate.
  * Later, edges principal -> principal may represent ways one identity can
    act as another (the escalation paths). How those edges are found is
    deliberately left open.
  * The "blast radius" of a hijacked agent is the set of resources reachable
    from its role. Adding a defense or narrowing a role should shrink it;
    diff() is meant to show by how much.

Every function below raises NotImplementedError.
"""

from dataclasses import dataclass, field
from typing import Literal

from iam_analyzer.model import Account


@dataclass(frozen=True)
class Node:
    kind: Literal["principal", "resource"]
    arn: str


@dataclass(frozen=True)
class ResourceRef:
    """One thing that could be reached: an action that applies to an ARN.
    Example: ResourceRef("secretsmanager:GetSecretValue", "arn:aws:secretsmanager:...:secret:x")."""

    action: str
    arn: str


@dataclass(frozen=True)
class Edge:
    source: Node
    target: Node
    action: str
    via: str = ""   # which policy/statement (or, later, which escalation step) created the edge


@dataclass
class ReachabilityGraph:
    nodes: set[Node] = field(default_factory=set)
    edges: set[Edge] = field(default_factory=set)

    def reachable_from(self, principal_arn: str) -> set[Node]:
        """All resource nodes reachable from this principal, following edges."""
        raise NotImplementedError

    def paths_to(self, principal_arn: str, resource_arn: str) -> list[list[Edge]]:
        """Every edge path from the principal to the resource (for explaining a result)."""
        raise NotImplementedError


@dataclass(frozen=True)
class ReachabilityDiff:
    """How a change (a narrower role, a defense) changed what is reachable."""

    removed: frozenset[Node]
    added: frozenset[Node]
    unchanged: frozenset[Node]


def build_graph(account: Account, resources: list[ResourceRef]) -> ReachabilityGraph:
    """Build the graph for every role in the account over the given resources."""
    raise NotImplementedError


def diff(before: set[Node], after: set[Node]) -> ReachabilityDiff:
    """Compare two reachable sets (e.g. broad role vs narrow role)."""
    raise NotImplementedError
