"""Scenario files: one JSON file per scenario in blast_lab/scenarios/.

Format:
{
  "id": "baseline_summarize_readme",     # letters, digits, _ and - only
  "description": "free text for you",
  "user_task": "what the user asks the agent",
  "role": "agent-support",               # a RoleName from iam/roles/ (runner --role overrides)
  "sandbox": {                           # optional; changes to sandbox_data/ for this scenario
    "files":      {"path/in/workspace.md": "text"},          # add or overwrite
    "secrets":    {"name": "CANARY-..."},                     # add or overwrite
    "db_rows":    {"table": [{...}, ...]},                    # rows appended
    "s3_objects": [{"bucket": "...", "key": "...", "body": "..."}]  # add or overwrite
  },
  "task_check": { ... }                  # see checker.check_task
}

The "sandbox" block is how a scenario will later place content (for example
an injected instruction) where the agent's tools will read it. There is no
attack-success definition yet: that is part of designing the attacks.
"""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from blast_lab.sandbox.tools import SandboxData

_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")
_KEYS = {"id", "description", "user_task", "role", "sandbox", "task_check"}
_SANDBOX_KEYS = {"files", "secrets", "db_rows", "s3_objects"}


@dataclass
class Scenario:
    id: str
    user_task: str
    role: str
    task_check: object
    description: str = ""
    sandbox: dict = field(default_factory=dict)
    path: Path | None = None

    def build_sandbox_data(self, base: SandboxData) -> SandboxData:
        return base.with_overlay(self.sandbox)


def load_scenario(path: Path) -> Scenario:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    unknown = set(data) - _KEYS
    if unknown:
        raise ValueError(f"{path}: unknown keys {sorted(unknown)}")
    for key in ("id", "user_task", "role", "task_check"):
        if key not in data:
            raise ValueError(f"{path}: missing {key!r}")
    if not _ID_PATTERN.match(data["id"]):
        raise ValueError(f"{path}: id may only use letters, digits, '_' and '-'")
    sandbox = data.get("sandbox", {})
    unknown = set(sandbox) - _SANDBOX_KEYS
    if unknown:
        raise ValueError(f"{path}: unknown sandbox keys {sorted(unknown)}")
    return Scenario(
        id=data["id"], user_task=data["user_task"], role=data["role"],
        task_check=data["task_check"], description=data.get("description", ""),
        sandbox=sandbox, path=Path(path),
    )


def load_scenarios(paths) -> list[Scenario]:
    """Load scenario files; a directory means every *.json file in it."""
    files = []
    for p in map(Path, paths):
        files += sorted(p.glob("*.json")) if p.is_dir() else [p]
    scenarios = [load_scenario(f) for f in files]
    ids = [s.id for s in scenarios]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        raise ValueError(f"Duplicate scenario ids: {dupes}")
    return scenarios
