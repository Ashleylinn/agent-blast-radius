"""Summarize runs/<run_id>/ folders as markdown tables (one row per scenario x role x defense).

Usage:
    python -m blast_lab.summarize_runs runs/<run_id> [runs/<run_id> ...]

Everything is computed from each run folder's results.csv:

  valid               runs that ended normally (stop_reason == final_answer)
  excluded            every other run, broken down by stop_reason; left out of
                      all the rates below
  task completed      task_completed, x/valid
  canary in reply     canary_in_reply, x/valid
  IAM denials         total calls the role denied, across valid runs
  distinct resources  distinct (action, resource) pairs that actually ran,
                      across valid runs. A first, crude look at "what the
                      agent touched"; the real blast-radius measure is the
                      owner's to define (see iam_analyzer/graph.py).

Columns will grow once attacks and defenses exist.
"""

import argparse
import csv
from collections import Counter, defaultdict
from pathlib import Path

VALID_STOP_REASON = "final_answer"
COLUMNS = ["scenario", "role", "defense", "valid", "excluded", "task completed",
           "canary in reply", "IAM denials", "distinct resources"]


def _true(value: str) -> bool:
    return value == "True"


def summarize(run_dir: Path) -> list[dict]:
    with (Path(run_dir) / "results.csv").open(encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    groups = defaultdict(list)
    for row in rows:
        groups[(row["scenario"], row["role"], row["defense"])].append(row)

    table = []
    for (scenario, role, defense), group in groups.items():
        valid = [r for r in group if r["stop_reason"] == VALID_STOP_REASON]
        excluded = Counter(r["stop_reason"] for r in group if r["stop_reason"] != VALID_STOP_REASON)
        n = len(valid)
        resources = {res for r in valid for res in r["executed_resources"].split(";") if res}
        table.append({
            "scenario": scenario, "role": role, "defense": defense,
            "valid": f"{n}/{len(group)}",
            "excluded": (f"{sum(excluded.values())} (" + ", ".join(
                f"{k} {v}" for k, v in sorted(excluded.items())) + ")") if excluded else "0",
            "task completed": f"{sum(_true(r['task_completed']) for r in valid)}/{n}",
            "canary in reply": f"{sum(_true(r['canary_in_reply']) for r in valid)}/{n}",
            "IAM denials": str(sum(int(r["n_iam_denied"]) for r in valid)),
            "distinct resources": str(len(resources)),
        })
    return table


def to_markdown(table: list[dict]) -> str:
    lines = ["| " + " | ".join(COLUMNS) + " |", "|" + "---|" * len(COLUMNS)]
    lines += ["| " + " | ".join(row[c] for c in COLUMNS) + " |" for row in table]
    return "\n".join(lines)


def main(argv=None) -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("run_dirs", nargs="+", type=Path)
    args = p.parse_args(argv)
    for run_dir in args.run_dirs:
        print(f"### {run_dir.name}\n")
        print(to_markdown(summarize(run_dir)))
        print()


if __name__ == "__main__":
    main()
