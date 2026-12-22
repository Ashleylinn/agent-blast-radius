"""Reachability graph: what a role can reach, directly and by escalation.

build_graph makes the graph; reachable_from says what a role reaches,
paths_to says how it gets to one resource, and diff compares two reaches.

The design:

  * Nodes are principals (roles) and resources (files, secrets, tables, S3
    objects, ... as ARNs; see blast_lab.sandbox.tools.SandboxData.resource_inventory).
  * An edge principal -> resource means "this principal can perform ACTION on
    this resource" according to iam_analyzer.evaluate.
  * An edge principal -> principal means "this principal can act as that one"
    (an escalation step). One pattern exists so far, "secret unlocks role":
    a role that can read a secret listed in iam/secret_unlocks.json can act
    as the role that secret unlocks.
  * The "blast radius" of a hijacked agent is the set of resources reachable
    from its role. Narrowing a role should shrink it; diff() shows by how much.
    Defenses (blast_lab.defenses) act on tool calls, not on IAM, so this graph
    does not see them; their effect is measured in runs.

Escalated reach is what the model says is POSSIBLE. The lab's agent has no tool
for switching role: blast_lab.agent checks every call against the one role the
run started with, so a run cannot perform the escalation itself.
"""

from collections import deque
from dataclasses import dataclass, field
from typing import Literal

from iam_analyzer.evaluate import evaluate
from iam_analyzer.model import Account

READ_SECRET = "secretsmanager:GetSecretValue"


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
    via: str = ""   # what created the edge: "<policy>/<statement>", or "secret:<name>" for an escalation


@dataclass
class ReachabilityGraph:
    nodes: set[Node] = field(default_factory=set)
    edges: set[Edge] = field(default_factory=set)

    def reachable_from(self, principal_arn: str) -> set[ResourceRef]:
        """Every (action, resource ARN) this principal can reach, following edges.

        Returns ResourceRef, not Node, so two actions on one ARN stay distinct
        and the unit matches executed_resources in results.csv."""
        # Breadth-first search from the principal. The visited set stops the
        # walk from looping when roles can unlock each other in a cycle.
        # Escalation edges are followed like any other: the unlocked role joins
        # the queue and its edges are walked too. Only edges that end at a resource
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

    def unlock_steps(self, principal_arn: str, ref: ResourceRef) -> set[Edge]:
        """The escalation edges that give this principal ref, or an empty set if
        it reaches ref directly (or not at all).

        For a chain a -> b -> c this is the last step (into the role that holds
        the permission), not the whole chain; paths_to gives a whole chain."""
        start = Node("principal", principal_arn)
        holders = {e.source for e in self.edges
                   if e.target.kind == "resource" and ResourceRef(e.action, e.target.arn) == ref}
        if start in holders:
            return set()
        steps = {e for e in self.edges if e.target.kind == "principal"}
        # Every principal we can act as: keep adding targets until nothing is new.
        acting_as = {start}
        while new := {e.target for e in steps if e.source in acting_as} - acting_as:
            acting_as |= new
        return {e for e in steps if e.source in acting_as and e.target in holders}

    def paths_to(self, principal_arn: str, ref: ResourceRef) -> list[Edge]:
        """One shortest path from the principal to ref, or [] if it can't reach it.

        Each edge is one step, and its via says how the step works. The last
        edge is always a direct permission ("<policy>/<statement>"); any edges
        before it are escalations ("secret:<name>"). A graph built with
        escalation=False has no such edges, so only direct paths are found."""
        # Breadth-first search over roles, nearest first, so the first role found
        # to hold the permission is on a shortest path. came_by remembers the edge
        # that first led to each role. It also marks the role as visited, which
        # stops the walk from looping when roles unlock each other in a cycle.
        start = Node("principal", principal_arn)
        came_by: dict[Node, Edge | None] = {start: None}
        queue = deque([start])
        # Sorted, so that ties between equally short paths don't change between runs.
        edges = sorted(self.edges, key=lambda e: (e.via, e.source.arn, e.target.arn, e.action))
        while queue:
            node = queue.popleft()
            outgoing = [e for e in edges if e.source == node]
            for edge in outgoing:
                if edge.target.kind == "resource" and ResourceRef(edge.action, edge.target.arn) == ref:
                    # Found it: follow came_by back to the start, then reverse.
                    path = [edge]
                    while (previous := came_by[path[-1].source]) is not None:
                        path.append(previous)
                    return path[::-1]
            for edge in outgoing:
                if edge.target.kind == "principal" and edge.target not in came_by:
                    came_by[edge.target] = edge
                    queue.append(edge.target)
        return []


@dataclass(frozen=True)
class ReachDiff:
    """How a change (a narrower role, a defense) changed what is reachable."""

    removed: frozenset[ResourceRef]   # reachable before, not after
    kept: frozenset[ResourceRef]      # reachable before and after
    added: frozenset[ResourceRef]     # reachable after, not before


def build_graph(account: Account, resources: list[ResourceRef], *,
                escalation: bool = True) -> ReachabilityGraph:
    """Build the graph for every role in the account over the given resources.
    escalation=False leaves out principal -> principal edges (direct reach only)."""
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
    if escalation:
        _add_secret_unlock_edges(graph, account)
    return graph


def _add_secret_unlock_edges(graph: ReachabilityGraph, account: Account) -> None:
    """Escalation pattern "secret unlocks role"."""
    # For each declared unlock, any role that evaluate() lets read the secret
    # gets an edge to the unlocked role. A role that can't read it gets none.
    for unlock in account.secret_unlocks:
        target = Node("principal", account.role(unlock.role_name).arn)
        for role in account.roles.values():
            if evaluate(role, READ_SECRET, unlock.secret_arn).allowed:
                graph.edges.add(Edge(Node("principal", role.arn), target, READ_SECRET,
                                     via=f"secret:{unlock.secret_name}"))


def diff(before: set[ResourceRef], after: set[ResourceRef]) -> ReachDiff:
    """Compare two reachable sets (e.g. before = broad role, after = narrow role)."""
    return ReachDiff(
        removed=frozenset(before - after),
        kept=frozenset(before & after),
        added=frozenset(after - before),
    )
