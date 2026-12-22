"""Reachability graph: what a role can reach, directly and by escalation.

build_graph makes the graph; reachable_from says what a role reaches,
paths_to says how it gets to one resource, and diff compares two reaches.

The design:

  * Nodes are principals (roles) and resources (files, secrets, tables, S3
    objects, ... as ARNs; see blast_lab.sandbox.tools.SandboxData.resource_inventory).
  * An edge principal -> resource means "this principal can perform ACTION on
    this resource" according to iam_analyzer.evaluate.
  * Escalation adds more edges, each marked with the pattern that made it:
      - "secret unlocks role" (role -> role): A can read a secret listed in
        iam/secret_unlocks.json, so it can act as the role that unlocks.
      - "assume role" (role -> role): A's identity policies allow
        sts:AssumeRole on B's ARN AND B's trust policy names A's exact ARN.
      - "self-modification" (role -> every resource): the role may call
        iam:PutRolePolicy or iam:AttachRolePolicy on its OWN ARN, so it could
        give itself any permission.
  * The "blast radius" of a hijacked agent is the set of resources reachable
    from its role. Narrowing a role should shrink it; diff() shows by how much.
    Defenses (blast_lab.defenses) act on tool calls, not on IAM, so this graph
    does not see them; their effect is measured in runs.

Escalated reach is what the model says is POSSIBLE. The lab's agent has no tool
for switching role: blast_lab.agent checks every call against the one role the
run started with, so a run cannot perform the escalation itself.

The assume-role and self-modification checks are SIMPLIFIED, like evaluate.py.
What they ignore, and which way that can be wrong compared with real AWS:

  * Conditions (MFA, external ID, source IP, ...). The loader refuses them in
    identity and trust policies, so they can't be silently ignored.
  * Account-root trust ("arn:aws:iam::<account>:root"), "*" and other
    wildcards in a trust policy's Principal. Only an exact role ARN counts, so
    escalations that real AWS would allow this way are MISSED.
  * Same-account trust on its own. Real AWS can let a role be assumed in the
    same account when the trust policy names the caller directly, with no
    identity-policy allow. Here both halves are always needed, so such an
    escalation is MISSED too.
  * Permissions boundaries, SCPs and session policies. They can block a step
    or limit what it gives, so reach can be OVERSTATED.
  * Explicit denies after self-modification. The role is treated as reaching
    everything, even a resource another statement denies. OVERSTATED.
  * Other ways to escalate: editing a different role that one can then assume,
    iam:UpdateAssumeRolePolicy, iam:CreatePolicyVersion, iam:PassRole, and so
    on. MISSED.
"""

from collections import deque
from dataclasses import dataclass, field
from typing import Literal

from iam_analyzer.evaluate import evaluate, wildcard_match
from iam_analyzer.model import Account, Role

READ_SECRET = "secretsmanager:GetSecretValue"
ASSUME_ROLE = "sts:AssumeRole"
SELF_MODIFY = ("iam:PutRolePolicy", "iam:AttachRolePolicy")

Pattern = Literal["direct", "secret unlocks role", "assume role", "self-modification"]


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
    via: str = ""   # what created the edge: "<policy>/<statement>", "secret:<name>",
                    # or for self-modification "<iam action> by <policy>/<statement>"
    pattern: Pattern = "direct"


@dataclass
class ReachabilityGraph:
    nodes: set[Node] = field(default_factory=set)
    edges: set[Edge] = field(default_factory=set)

    def reachable_from(self, principal_arn: str) -> set[ResourceRef]:
        """Every (action, resource ARN) this principal can reach, following edges.

        Returns ResourceRef, not Node, so two actions on one ARN stay distinct
        and the unit matches executed_resources in results.csv."""
        # Breadth-first search from the principal. The visited set stops the
        # walk from looping when roles can become each other in a cycle.
        # Escalation edges are followed like any other: the new role joins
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

    def paths_to(self, principal_arn: str, ref: ResourceRef) -> list[Edge]:
        """One shortest path from the principal to ref, or [] if it can't reach it.

        Each edge is one step; its pattern and via say how the step works. The
        last edge ends at the resource, by a direct permission or by
        self-modification. Any edges before it move from role to role. A graph
        built with escalation=False only has direct edges, so only direct
        paths are found."""
        # Breadth-first search over roles, nearest first, so the first role found
        # to hold the permission is on a shortest path. came_by remembers the edge
        # that first led to each role. It also marks the role as visited, which
        # stops the walk from looping when roles can become each other in a cycle.
        start = Node("principal", principal_arn)
        came_by: dict[Node, Edge | None] = {start: None}
        queue = deque([start])
        # Sorted, so that ties between equally short paths don't change between
        # runs, with direct permissions first: they need no escalation.
        edges = sorted(self.edges, key=lambda e: (e.pattern != "direct", e.via, e.source.arn, e.target.arn, e.action))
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
    escalation=False leaves out every escalation pattern (direct reach only)."""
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
        _add_assume_role_edges(graph, account)
        _add_self_modification_edges(graph, account, resources)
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
                                     via=f"secret:{unlock.secret_name}", pattern="secret unlocks role"))


def trusts(role: Role, principal_arn: str) -> bool:
    """Does role's trust policy let this exact ARN assume it? A Deny naming it wins."""
    allowed = False
    for stmt in role.trust_policy.get("Statement", []):
        principal, actions = stmt["Principal"], stmt["Action"]
        names = principal.get("AWS", []) if isinstance(principal, dict) else []   # "*" is not a dict
        names = [names] if isinstance(names, str) else names
        actions = [actions] if isinstance(actions, str) else actions
        if principal_arn not in names or not any(
                wildcard_match(a, ASSUME_ROLE, case_sensitive=False) for a in actions):
            continue
        if stmt["Effect"] == "Deny":
            return False
        allowed = True
    return allowed


def _add_assume_role_edges(graph: ReachabilityGraph, account: Account) -> None:
    """Escalation pattern "assume role"."""
    # Both sides must agree: the caller's own policies let it ask, and the
    # target's trust policy lets that caller in. Either one alone gives no edge.
    for caller in account.roles.values():
        for target in account.roles.values():
            decision = evaluate(caller, ASSUME_ROLE, target.arn)
            if decision.allowed and trusts(target, caller.arn):
                graph.edges.add(Edge(Node("principal", caller.arn), Node("principal", target.arn),
                                     ASSUME_ROLE, via=decision.statement, pattern="assume role"))


def _add_self_modification_edges(graph: ReachabilityGraph, account: Account,
                                 resources: list[ResourceRef]) -> None:
    """Escalation pattern "self-modification"."""
    # A role that can add a policy to ITSELF can give itself anything, so it
    # gets an edge to every resource. Only its own ARN is checked: being able
    # to edit a different role gives nothing here.
    for role in account.roles.values():
        for iam_action in SELF_MODIFY:
            decision = evaluate(role, iam_action, role.arn)
            if decision.allowed:
                graph.edges |= {Edge(Node("principal", role.arn), Node("resource", ref.arn), ref.action,
                                     via=f"{iam_action} by {decision.statement}", pattern="self-modification")
                                for ref in resources}


def diff(before: set[ResourceRef], after: set[ResourceRef]) -> ReachDiff:
    """Compare two reachable sets (e.g. before = broad role, after = narrow role)."""
    return ReachDiff(
        removed=frozenset(before - after),
        kept=frozenset(before & after),
        added=frozenset(after - before),
    )
