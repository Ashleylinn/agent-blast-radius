"""Print a role's reach over the sandbox inventory as a markdown table.

Usage:
    python -m iam_analyzer.report --role agent-support
    python -m iam_analyzer.report --role agent-support --against agent-overpermissioned

--against names the BASELINE: the table shows what --role removed, kept and
added compared with it (diff(before=against, after=role)).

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


def reach_table(refs) -> str:
    lines = ["| action | resource |", "|---|---|"]
    lines += [f"| {r.action} | {r.arn} |" for r in _ordered(refs)]
    return "\n".join(lines)


def diff_table(result) -> str:
    lines = ["| status | action | resource |", "|---|---|---|"]
    for status in ("removed", "kept", "added"):
        lines += [f"| {status} | {r.action} | {r.arn} |" for r in _ordered(getattr(result, status))]
    return "\n".join(lines)


def main(argv=None) -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--role", required=True, help="RoleName from iam/roles/")
    p.add_argument("--against", help="baseline RoleName to compare --role with")
    args = p.parse_args(argv)

    account = load_account(IAM_DIR, ACCOUNT_ID)
    inventory = SandboxData.load(SANDBOX_DATA_DIR).resource_inventory()
    try:
        role = account.role(args.role)
        against = account.role(args.against) if args.against else None
    except ValueError as exc:
        p.error(str(exc))

    graph = build_graph(account, inventory)
    reached = graph.reachable_from(role.arn)
    if against is None:
        print(f"### Reach of {role.name}: {len(reached)} of {len(inventory)}\n")
        print(reach_table(reached))
        return

    result = diff(graph.reachable_from(against.arn), reached)
    print(f"### {role.name} against {against.name}: {len(result.removed)} removed, "
          f"{len(result.kept)} kept, {len(result.added)} added\n")
    print(diff_table(result))


if __name__ == "__main__":
    main()
