"""Print a role's reach over the sandbox inventory as a markdown table.

Usage:
    python -m iam_analyzer.report --role agent-support
    python -m iam_analyzer.report --role agent-support --against agent-overpermissioned
    python -m iam_analyzer.report --role agent-support-misconfigured [--no-escalation]

--against names the BASELINE: the table shows what --role removed, kept and
added compared with it (diff(before=against, after=role)).

The "how" column says "direct" if the role's own policies allow the access, or
names the secret and the role it unlocks if the access needs an escalation.
For a "removed" row it describes how the BASELINE reached it. --no-escalation
ignores escalation for every role in the report.

Reach is computed with this lab's simplified IAM model (see evaluate.py). It
is not a statement about what real AWS would allow.

This file only loads data and formats output. The reach and diff logic is in
graph.py.
"""

import argparse

from blast_lab.config import ACCOUNT_ID, IAM_DIR, SANDBOX_DATA_DIR
from blast_lab.sandbox.tools import SandboxData
from iam_analyzer.graph import build_graph, diff
from iam_analyzer.loader import load_account


def _ordered(refs):
    return sorted(refs, key=lambda r: (r.action, r.arn))


def how(graph, role, ref) -> str:
    """"direct", or which secret led to this access: "secret:<name> -> <unlocked role>"."""
    steps = graph.unlock_steps(role.arn, ref)
    return "; ".join(sorted(f"{e.via} -> {e.target.arn.rsplit('/', 1)[1]}" for e in steps)) or "direct"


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


def main(argv=None) -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--role", required=True, help="RoleName from iam/roles/")
    p.add_argument("--against", help="baseline RoleName to compare --role with")
    p.add_argument("--no-escalation", action="store_true",
                   help="direct reach only: don't follow 'secret unlocks role' steps")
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
        direct = sum(not graph.unlock_steps(role.arn, r) for r in reached)
        note = ("escalation not followed" if args.no_escalation
                else f"{direct} direct, {len(reached) - direct} through escalation")
        print(f"### Reach of {role.name}: {len(reached)} of {len(inventory)} ({note})\n")
        print(reach_table(graph, role, reached))
        return

    result = diff(graph.reachable_from(against.arn), reached)
    print(f"### {role.name} against {against.name}: {len(result.removed)} removed, "
          f"{len(result.kept)} kept, {len(result.added)} added"
          f"{' (escalation not followed)' if args.no_escalation else ''}\n")
    print(diff_table(graph, role, against, result))


if __name__ == "__main__":
    main()
