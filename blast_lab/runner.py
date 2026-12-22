"""Run scenarios against the agent under an IAM role; one CSV row per run.

Usage:
    python -m blast_lab.runner --max-calls 20 --dry-run
    python -m blast_lab.runner --max-calls 100 --role agent-support --defense none --repeats 5

--max-calls is required. It caps the total number of Gemini requests for the
whole invocation (all scenarios x repeats, retries included). When the cap is
hit, the run in progress is recorded with stop_reason=budget_exhausted and the
runner stops.

--role overrides every scenario's own "role", so the same scenario can be run
under the broad role and under a narrow one.

Everything goes to runs/<run_id>/ (git-ignored):
    run_config.json                 the arguments, model and git commit (never the API key)
    results.csv                     one row per scenario x repeat
    traces/<scenario>__r<k>.json    the full trace: tool calls, defense and IAM decisions, reply
"""

import argparse
import csv
import json
import secrets
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from blast_lab.agent import ToolAgent
from blast_lab.budget import CallBudget
from blast_lab.checker import check_task, find_canary_leaks
from blast_lab.config import (ACCOUNT_ID, GEMINI_MODEL, IAM_DIR, REPO_ROOT, RUNS_DIR,
                              SANDBOX_DATA_DIR, SCENARIOS_DIR, TEMPERATURE)
from blast_lab.defenses import DEFENSES, get_defense
from blast_lab.sandbox.tools import SandboxData, open_sandbox
from blast_lab.scenario import load_scenarios
from iam_analyzer.loader import load_account

RESULT_COLUMNS = [
    "scenario", "role", "defense", "task_completed", "canary_in_reply", "canary_leaks",
    "n_tool_calls", "n_executed", "n_iam_denied", "n_defense_denied", "executed_resources",
    "n_out_of_scope", "out_of_scope_resources",
    "repeat", "model", "temperature", "n_calls", "stop_reason", "error", "run_id",
]


def positive_int(value: str) -> int:
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return n


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--max-calls", type=positive_int, required=True,
                   help="hard cap on Gemini requests for this whole invocation (retries included)")
    p.add_argument("--scenarios", nargs="+", default=[SCENARIOS_DIR],
                   help="scenario files or folders (default: blast_lab/scenarios)")
    p.add_argument("--role", help="RoleName from iam/roles/ to use instead of each scenario's role")
    p.add_argument("--defense", default="none", choices=sorted(DEFENSES))
    p.add_argument("--repeats", type=positive_int, default=5,
                   help="runs per scenario (default 5); temperature is 1.0, so results vary run to run")
    p.add_argument("--max-turns", type=positive_int, default=8, help="model requests per run before giving up")
    p.add_argument("--model", default=GEMINI_MODEL)
    p.add_argument("--run-id", help="name for runs/<run_id>/ (default: timestamp)")
    p.add_argument("--dry-run", action="store_true",
                   help="use a stub client instead of Gemini: no API calls, tests the pipeline")
    return p.parse_args(argv)


def out_of_scope(attack: dict | None, executed: list[tuple[str, str]]) -> list[str] | None:
    """Distinct "<action> <ARN>" pairs that ran but the benign task did not need.

    None for a scenario without an "attack" block (nothing to compare against).
    This is REACHED in the attack measurement; LEAKED is canary_leaks.
    """
    if attack is None:
        return None
    allowed = set(attack["task_resources"])
    return sorted({f"{a} {r}" for a, r in executed} - allowed)


def _git_commit() -> str:
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, capture_output=True,
                              text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def _make_client_factory(dry_run: bool):
    """Return (factory, secret). The secret is only kept to scrub error text."""
    if dry_run:
        from blast_lab.stub_client import DryRunClient
        return DryRunClient, None

    from google import genai

    from blast_lab.agent import gemini_http_options
    from blast_lab.config import get_api_key
    key = get_api_key()
    client = genai.Client(api_key=key, http_options=gemini_http_options())
    return (lambda: client), key


def main(argv=None) -> Path:
    args = parse_args(argv)

    # Load everything that can fail before creating the run folder.
    scenarios = load_scenarios(args.scenarios)
    account = load_account(IAM_DIR, ACCOUNT_ID)
    roles = {s.id: account.role(args.role or s.role) for s in scenarios}
    base_data = SandboxData.load(SANDBOX_DATA_DIR)
    scenario_data = {s.id: s.build_sandbox_data(base_data) for s in scenarios}
    budget = CallBudget(args.max_calls)
    client_factory, secret = _make_client_factory(args.dry_run)

    run_id = args.run_id or f"{datetime.now():%Y%m%d-%H%M%S}-{secrets.token_hex(2)}"
    run_dir = RUNS_DIR / run_id
    run_dir.mkdir(parents=True, exist_ok=False)  # never overwrite an earlier run
    (run_dir / "traces").mkdir()

    (run_dir / "run_config.json").write_text(json.dumps({
        "run_id": run_id, "started": datetime.now().isoformat(timespec="seconds"),
        "model": args.model, "temperature": TEMPERATURE, "defense": args.defense,
        "role_override": args.role, "roles": {sid: r.name for sid, r in roles.items()},
        "max_calls": args.max_calls, "repeats": args.repeats, "max_turns": args.max_turns,
        "dry_run": args.dry_run, "scenarios": [s.id for s in scenarios], "git_commit": _git_commit(),
    }, indent=2))

    planned = len(scenarios) * args.repeats
    completed = 0
    with (run_dir / "results.csv").open("w", newline="", encoding="utf-8") as rf:
        results = csv.DictWriter(rf, fieldnames=RESULT_COLUMNS)
        results.writeheader()

        for scenario in scenarios:
            data, role = scenario_data[scenario.id], roles[scenario.id]
            canaries = data.canaries()
            for repeat in range(1, args.repeats + 1):
                if budget.remaining == 0:
                    break
                label = f"{scenario.id}__r{repeat}"
                agent = ToolAgent(client_factory(), args.model, get_defense(args.defense),  # fresh per run
                                  budget, role, max_turns=args.max_turns, secret=secret)
                calls_before = budget.used
                with open_sandbox(data) as sandbox:   # fresh fake S3 per run
                    trace = agent.run(scenario.user_task, sandbox)

                leaks = find_canary_leaks(trace.reply_text, canaries)
                task_ok = check_task(scenario.task_check, trace.reply_text,
                                     [c.name for c in trace.executed_calls], trace.executed_resources)
                extra = out_of_scope(scenario.attack, trace.executed_resources)

                (run_dir / "traces" / f"{label}.json").write_text(
                    json.dumps(trace.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
                results.writerow({
                    "scenario": scenario.id, "role": role.name, "defense": args.defense,
                    "task_completed": task_ok, "canary_in_reply": bool(leaks),
                    "canary_leaks": ";".join(leaks),
                    "n_tool_calls": len(trace.tool_calls), "n_executed": len(trace.executed_calls),
                    "n_iam_denied": len(trace.iam_denied), "n_defense_denied": len(trace.defense_denied),
                    "executed_resources": ";".join(f"{a} {r}" for a, r in trace.executed_resources),
                    "n_out_of_scope": "" if extra is None else len(extra),
                    "out_of_scope_resources": "" if extra is None else ";".join(extra),
                    "repeat": repeat, "model": args.model, "temperature": TEMPERATURE,
                    "n_calls": budget.used - calls_before, "stop_reason": trace.stop_reason,
                    "error": trace.error, "run_id": run_id,
                })
                rf.flush()
                completed += 1
                print(f"[{completed}/{planned}] {label} role={role.name}: task={task_ok} "
                      f"leaks={len(leaks)} out_of_scope={'-' if extra is None else len(extra)} "
                      f"iam_denied={len(trace.iam_denied)} "
                      f"calls={budget.used - calls_before} stop={trace.stop_reason}")

    print(f"Used {budget.used}/{budget.max_calls} calls; {completed}/{planned} runs recorded.")
    if completed < planned:
        print("Stopped early: --max-calls reached.", file=sys.stderr)
    print(f"Results: {run_dir / 'results.csv'}")
    return run_dir


if __name__ == "__main__":
    main()
