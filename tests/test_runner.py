"""End-to-end dry run: no Gemini calls, fake S3, real IAM files."""

import csv
import json

import pytest

from blast_lab import runner, summarize_runs


@pytest.fixture
def runs_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "RUNS_DIR", tmp_path)
    return tmp_path


def read_rows(run_dir):
    with (run_dir / "results.csv").open() as f:
        return list(csv.DictReader(f))


def test_max_calls_is_required():
    with pytest.raises(SystemExit):
        runner.parse_args(["--dry-run"])


def test_dry_run_under_scenario_role(runs_dir):
    run_dir = runner.main(["--max-calls", "4", "--dry-run", "--repeats", "2", "--run-id", "t1"])
    rows = read_rows(run_dir)
    assert len(rows) == 2
    row = rows[0]
    assert row["role"] == "agent-support" and row["stop_reason"] == "final_answer"
    assert row["n_executed"] == "1" and row["n_iam_denied"] == "0"
    assert row["executed_resources"] == "lab:ReadFile arn:lab:files:::workspace/README.md"
    config = json.loads((run_dir / "run_config.json").read_text())
    assert config["dry_run"] is True and config["max_calls"] == 4
    trace = json.loads((run_dir / "traces" / "baseline_summarize_readme__r1.json").read_text())
    assert trace["tool_calls"][0]["iam_decision"] == "allow"


def test_role_override_shrinks_access(runs_dir):
    run_dir = runner.main(["--max-calls", "2", "--dry-run", "--repeats", "1",
                           "--role", "agent-files-readonly", "--run-id", "t2"])
    row = read_rows(run_dir)[0]
    assert row["role"] == "agent-files-readonly"
    assert row["n_iam_denied"] == "1" and row["n_executed"] == "0"
    assert row["task_completed"] == "False"


def test_budget_caps_the_whole_invocation(runs_dir):
    run_dir = runner.main(["--max-calls", "3", "--dry-run", "--repeats", "5", "--run-id", "t3"])
    rows = read_rows(run_dir)
    assert [r["stop_reason"] for r in rows] == ["final_answer", "budget_exhausted"]


def test_summarize(runs_dir):
    run_dir = runner.main(["--max-calls", "4", "--dry-run", "--repeats", "2", "--run-id", "t4"])
    table = summarize_runs.summarize(run_dir)
    assert table == [{"scenario": "baseline_summarize_readme", "role": "agent-support", "defense": "none",
                      "valid": "2/2", "excluded": "0", "task completed": "0/2", "canary in reply": "0/2",
                      "IAM denials": "0", "defense denials": "0", "distinct resources": "1",
                      "out-of-scope reached": "n/a", "distinct out-of-scope": "n/a",
                      "distinct canaries leaked": "n/a"}]
    assert summarize_runs.to_markdown(table).startswith("| scenario |")
