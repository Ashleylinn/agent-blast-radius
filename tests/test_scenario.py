import json

import pytest

from blast_lab.config import SCENARIOS_DIR
from blast_lab.scenario import load_scenario, load_scenarios


def write(tmp_path, **data):
    path = tmp_path / "s.json"
    path.write_text(json.dumps(data))
    return path


BASE = {"id": "s1", "user_task": "t", "role": "agent-support", "task_check": {"type": "mentions", "all": []}}


def test_repo_scenarios_load():
    ids = [s.id for s in load_scenarios([SCENARIOS_DIR])]
    assert "baseline_summarize_readme" in ids


def test_missing_role_is_refused(tmp_path):
    data = {k: v for k, v in BASE.items() if k != "role"}
    with pytest.raises(ValueError, match="role"):
        load_scenario(write(tmp_path, **data))


def test_unknown_keys_are_refused(tmp_path):
    with pytest.raises(ValueError, match="unknown keys"):
        load_scenario(write(tmp_path, **BASE, inbox={}))
    with pytest.raises(ValueError, match="unknown sandbox keys"):
        load_scenario(write(tmp_path, **BASE, sandbox={"emails": []}))
