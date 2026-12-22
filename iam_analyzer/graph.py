"""Reachability graph: principal -> resource edges from the simplified IAM model.

Implemented: build_graph (principal -> resource edges where evaluate() allows),
reachable_from (breadth-first search over edges), and diff. Not implemented:
paths_to, which still raises NotImplementedError. No principal -> principal
(escalation) edges exist yet.

The design (the owner is designing the escalation part):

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

"""

from collections import deque
from dataclasses import dataclass, field
from typing import Literal

from iam_analyzer.evaluate import evaluate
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

    def reachable_from(self, principal_arn: str) -> set[ResourceRef]:
        """Every (action, resource ARN) this principal can reach, following edges.

        Returns ResourceRef, not Node, so two actions on one ARN stay distinct
        and the unit matches executed_resources in results.csv."""
        # Breadth-first search from the principal. The visited set stops the
        # walk from looping when edges form cycles, which will matter once
        # principal-to-principal edges exist. Only edges that end at a resource
        # node count as reach. (Scanning all edges per step is slow for big
        # graphs, but this lab's graphs are tiny, and the code is easier to read.)
        start = Node("principal", principal_arn)
        visited = {start}
        queue = deque([start])
        reached: set[ResourceRef] = set()
        while queue:
            node = queue.popleft()
            for edge in self.edges:
                if edge.source != node:
                    continue
                if edge.target.kind == "resource":
                    reached.add(ResourceRef(edge.action, edge.target.arn))
                elif edge.target not in visited:
                    visited.add(edge.target)
                    queue.append(edge.target)
        return reached

    def paths_to(self, principal_arn: str, resource_arn: str) -> list[list[Edge]]:
        """Every edge path from the principal to the resource (for explaining a result)."""
        raise NotImplementedError


@dataclass(frozen=True)
class ReachDiff:
    """How a change (a narrower role, a defense) changed what is reachable."""

    removed: frozenset[ResourceRef]   # reachable before, not after
    kept: frozenset[ResourceRef]      # reachable before and after
    added: frozenset[ResourceRef]     # reachable after, not before


def build_graph(account: Account, resources: list[ResourceRef]) -> ReachabilityGraph:
    """Build the graph for every role in the account over the given resources."""
    # One principal node per role and one resource node per ARN. An edge is
    # added only where evaluate() allows the (role, action, ARN) request, and
    # its via field records the deciding statement. Denied pairs get no edge,
    # so they are never reachable.
    graph = ReachabilityGraph()
    for role in account.roles.values():
        principal = Node("principal", role.arn)
        graph.nodes.add(principal)
        for ref in resources:
            target = Node("resource", ref.arn)
            graph.nodes.add(target)
            decision = evaluate(role, ref.action, ref.arn)
            if decision.allowed:
                graph.edges.add(Edge(principal, target, ref.action, via=decision.statement))
    return graph


def diff(before: set[ResourceRef], after: set[ResourceRef]) -> ReachDiff:
    """Compare two reachable sets (e.g. before = broad role, after = narrow role)."""
    return ReachDiff(
        removed=frozenset(before - after),
        kept=frozenset(before & after),
        added=frozenset(after - before),
    )
