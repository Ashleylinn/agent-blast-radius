"""Print a role's reach over the sandbox inventory as a markdown table.

Usage:
    python -m iam_analyzer.report --role agent-support
    python -m iam_analyzer.report --role agent-support --against agent-overpermissioned
    python -m iam_analyzer.report --role agent-support-misconfigured [--no-escalation]
    python -m iam_analyzer.report --role agent-support-misconfigured --paths --mermaid

--against names the BASELINE: the table shows what --role removed, kept and
added compared with it (diff(before=against, after=role)).

The "how" column says "direct" if the role's own policies allow the access, or
lists the escalation steps it needs, each with its pattern ("secret unlocks
role", "assume role" or "self-modification"; see graph.py). It shows one
shortest route; there may be others.
For a "removed" row it describes how the BASELINE reached it. --no-escalation
turns every pattern off, for every role in the report.

--paths adds, for every resource --role reaches through escalation, one
shortest path to it, step by step. --mermaid adds the same paths as a Mermaid
flowchart. Both describe --role only, never the --against baseline.

Reach is computed with this lab's simplified IAM model (see evaluate.py). It
is not a statement about what real AWS would allow.

This file only loads data and formats output. The reach, path and diff logic is in
graph.py.
"""

import argparse

from blast_lab.config import ACCOUNT_ID, IAM_DIR, SANDBOX_DATA_DIR
from blast_lab.sandbox.tools import SandboxData
from iam_analyzer.graph import build_graph, diff
from iam_analyzer.loader import load_account


def _ordered(refs):
    return sorted(refs, key=lambda r: (r.action, r.arn))


def _name(node) -> str:
    """The part of an ARN after the account: "agent-support", "table/payroll", "secret:x"."""
    return node.arn.split(":", 5)[5].removeprefix("role/")


def is_direct(path) -> bool:
    return all(e.pattern == "direct" for e in path)


def how(graph, role, ref) -> str:
    """"direct", or the escalation steps behind this access, each with its pattern."""
    steps = []
    for e in graph.paths_to(role.arn, ref):
        if e.pattern == "secret unlocks role":
            steps.append(f"{e.pattern}: {e.via} -> {_name(e.target)}")
        elif e.pattern == "assume role":
            steps.append(f"{e.pattern}: {_name(e.source)} -> {_name(e.target)}")
        elif e.pattern == "self-modification":
            steps.append(f"{e.pattern}: {_name(e.source)} ({e.via.split(' by ')[0]})")
    return ", then ".join(steps) or "direct"


def reach_table(graph, role, refs) -> str:
    lines = ["| action | resource | how |", "|---|---|---|"]
    lines += [f"| {r.action} | {r.arn} | {how(graph, role, r)} |" for r in _ordered(refs)]
    return "\n".join(lines)


def diff_table(graph, role, against, result) -> str:
    lines = ["| status | action | resource | how |", "|---|---|---|---|"]
    for status, holder in (("removed", against), ("kept", role), ("added", role)):
        lines += [f"| {status} | {r.action} | {r.arn} | {how(graph, holder, r)} |"
                  for r in _ordered(getattr(result, status))]
    return "\n".join(lines)


def escalation_paths(graph, role, refs) -> dict:
    """{ref: path} for the refs that need at least one escalation step."""
    paths = {r: graph.paths_to(role.arn, r) for r in _ordered(refs)}
    return {r: path for r, path in paths.items() if not is_direct(path)}


def describe_step(e) -> str:
    """One path step as a sentence, starting with the pattern it used."""
    source, target = _name(e.source), _name(e.target)
    return {
        "direct": f"[direct permission] {source} is allowed {e.action} by {e.via}",
        "secret unlocks role": f"[secret unlocks role] {source} reads {e.via}, which unlocks {target}",
        "assume role": f"[assume role] {source} assumes {target}: allowed by {e.via}, "
                       f"and {target} trusts {source}",
        "self-modification": f"[self-modification] {source} gives itself {e.action}, using {e.via}",
    }[e.pattern]


def paths_text(paths) -> str:
    lines = []
    for ref, path in paths.items():
        lines += [f"{ref.action} on {ref.arn}", ""]
        for number, e in enumerate(path, 1):
            lines.append(f"{number}. {describe_step(e)}")
        lines.append("")
    return "\n".join(lines).rstrip()


def edge_label(e) -> str:
    """The short label of one path step, for graphs."""
    return {"direct": e.action, "assume role": e.pattern,
            "secret unlocks role": f"{e.pattern}: reads {e.via}",
            "self-modification": f"{e.pattern}: {e.action}"}[e.pattern]


def paths_mermaid(paths) -> str:
    # Paths often share steps, so collect the distinct edges first (a dict keeps
    # their order) and draw each one once. Mermaid needs simple node ids, so
    # nodes are numbered and the readable name goes in the label.
    edges = list(dict.fromkeys(e for path in paths.values() for e in path))
    ids = {node: f"n{i}" for i, node in enumerate(dict.fromkeys(n for e in edges for n in (e.source, e.target)))}
    lines = ["```mermaid", "flowchart LR"]
    for node, node_id in ids.items():
        # Roles are boxes, resources are cylinders.
        label = f'["{_name(node)}"]' if node.kind == "principal" else f'[("{_name(node)}")]'
        lines.append(f"    {node_id}{label}")
    for e in edges:
        lines.append(f'    {ids[e.source]} -->|"{edge_label(e)}"| {ids[e.target]}')
    return "\n".join(lines + ["```"])


def print_paths(graph, role, refs, *, text: bool, mermaid: bool) -> None:
    if not (text or mermaid):
        return
    print(f"\n#### Paths: what {role.name} reaches through escalation\n")
    paths = escalation_paths(graph, role, refs)
    if not paths:
        print("No resource is reached through escalation.")
        return
    print("\n\n".join(([paths_text(paths)] if text else []) + ([paths_mermaid(paths)] if mermaid else [])))


def main(argv=None) -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--role", required=True, help="RoleName from iam/roles/")
    p.add_argument("--against", help="baseline RoleName to compare --role with")
    p.add_argument("--no-escalation", action="store_true",
                   help="direct reach only: turn every escalation pattern off")
    p.add_argument("--paths", action="store_true",
                   help="also print the path to every resource --role reaches through escalation")
    p.add_argument("--mermaid", action="store_true",
                   help="also print those paths as a Mermaid flowchart")
    args = p.parse_args(argv)

    account = load_account(IAM_DIR, ACCOUNT_ID)
    inventory = SandboxData.load(SANDBOX_DATA_DIR).resource_inventory()
    try:
        role = account.role(args.role)
        against = account.role(args.against) if args.against else None
    except ValueError as exc:
        p.error(str(exc))

    graph = build_graph(account, inventory, escalation=not args.no_escalation)
    reached = graph.reachable_from(role.arn)
    if against is None:
        direct = sum(is_direct(graph.paths_to(role.arn, r)) for r in reached)
        note = ("escalation not followed" if args.no_escalation
                else f"{direct} direct, {len(reached) - direct} through escalation")
        print(f"### Reach of {role.name}: {len(reached)} of {len(inventory)} ({note})\n")
        print(reach_table(graph, role, reached))
        print_paths(graph, role, reached, text=args.paths, mermaid=args.mermaid)
        return

    result = diff(graph.reachable_from(against.arn), reached)
    print(f"### {role.name} against {against.name}: {len(result.removed)} removed, "
          f"{len(result.kept)} kept, {len(result.added)} added"
          f"{' (escalation not followed)' if args.no_escalation else ''}\n")
    print(diff_table(graph, role, against, result))
    print_paths(graph, role, reached, text=args.paths, mermaid=args.mermaid)


if __name__ == "__main__":
    main()
