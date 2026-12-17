# agent-blast-radius

How far can a hijacked AI agent reach? This lab takes over a tool-using agent
with a prompt injection, analyzes what its IAM role lets it reach, then adds
defenses and measures how much the reachable set shrinks.

Everything runs locally: the agent's files, secrets and database are JSON in
`sandbox_data/`, its S3 calls go to moto (in-process fake AWS), and its IAM
roles are JSON in `iam/`. No real AWS, no cost.

**Status:** scaffold only. The agent loop, tools, IAM loading and a
simplified policy check work. Attacks, defenses and the reachability /
escalation analysis are not written yet.

See [CLAUDE.md](CLAUDE.md) for the rules, the layout and the commands, and
[`iam_analyzer/evaluate.py`](iam_analyzer/evaluate.py) for exactly what the
simplified IAM model does and does not cover.

```bash
uv venv --python 3.12 .venv && uv pip install --python .venv/bin/python -r requirements.txt
.venv/bin/python -m pytest
.venv/bin/python -m blast_lab.runner --max-calls 20 --dry-run
```
