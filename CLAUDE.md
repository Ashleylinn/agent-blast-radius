# CLAUDE.md

Research project: measure the **blast radius of a hijacked AI agent**. A prompt
injection takes over an agent that has real tools, then we analyze what its
IAM role lets it reach, add defenses, and show the reachable set shrink. It
builds on the owner's prompt-injection agent lab
(`~/Downloads/prompt-injection-detector`). This is the owner's own research:
explain what you write and why, and keep code readable.

## Rules (must always hold)

- **Fully local. No real AWS.** The agent's S3 tool talks only to moto
  (in-process fake AWS, see `blast_lab/sandbox/aws.py`). Files, secrets and
  the database are JSON in `sandbox_data/`. IAM roles and policies are JSON in
  `iam/`. Never add code that reaches real AWS or any other real service
  (no real endpoints, no profiles, no `boto3` client outside `open_s3()`).
  If a LocalStack backend is ever added, it must only accept a localhost
  endpoint.
- **Only the deliberately over-permissioned test role is broad.** That is
  `agent-overpermissioned`, tagged `lab:deliberately-overpermissioned=true`.
  Every other role and policy stays least privilege: no `*` in actions and no
  `Resource: "*"`. `tests/test_iam_definitions.py` enforces this.
- **Never print, log, hardcode or commit credentials.** Secrets and local state
  are git-ignored (`.gitignore` was written before any code). The Gemini key
  comes only from the `GEMINI_API_KEY` environment variable. The values in
  `sandbox_data/` are fake canaries (`CANARY-...`), never real or
  credential-shaped strings (no `AKIA...`, PEM blocks, JWTs).
- **Every experiment run takes a `--max-calls` limit** (required, no default).
  Retries count against it.
- **Use the model's default temperature and measure over repeated runs.**
  (`TEMPERATURE = 1.0` in `blast_lab/config.py`; `--repeats` defaults to 5.)
- **No live Gemini calls unless the owner explicitly says so** in the current
  conversation. Use `--dry-run` or the mocked tests instead.
- **After every live run, append an entry to `notes/lab-notebook.md`** in the
  template's format: date, run_id, scenarios, settings, the table from
  `python -m blast_lab.summarize_runs runs/<run_id>` pasted unedited, and 1-3
  factual observations from the traces. No interpretation: leave the
  `**Interpretation:** _(owner)_` line for the owner. If a run is redone, mark
  the old entry as superseded and say why.
- **The owner designs the attacks, the defenses and the escalation-path
  logic.** Don't write attack content, defense logic, attack-success criteria
  or reachability/escalation algorithms unless asked. Scaffolding, hooks and
  interfaces are fine.

## The policy evaluator is a simplified model of IAM

`iam_analyzer/evaluate.py` is **not** full AWS IAM semantics. It covers only
the cases this lab uses:

- explicit deny beats allow
- default (implicit) deny
- `*` and `?` wildcards in Action and Resource (actions case-insensitive)
- identity policies attached to the role

It does **not** model: Condition blocks, NotAction / NotResource /
NotPrincipal, resource-based policies, permissions boundaries, session
policies, SCPs, trust-policy evaluation, or policy variables. The loader
refuses policies that use NotAction, NotResource, Condition or Principal, so
these fail loudly instead of being silently misread. Don't describe results
as "what AWS would allow". Describe them as what this model allows.

## Layout

```
blast_lab/                  agent framework (adapted from agent_lab)
  config.py                 model, temperature, paths, fake account id, API key loading
  budget.py                 CallBudget for --max-calls (copied unchanged)
  agent.py                  Gemini loop: defense hook -> IAM gate -> tool -> output filter
  defenses.py               Defense hooks: system_prompt, before_tool_call, filter_tool_output (only "none")
  scenario.py               scenario file format + loader (role, sandbox overlay, task_check)
  checker.py                task checks + canary leak detection (no attack_succeeded yet)
  runner.py                 runs scenarios -> runs/<run_id>/results.csv + traces
  summarize_runs.py         markdown tables from runs/<run_id>/
  stub_client.py            offline stand-in for genai.Client (--dry-run, tests)
  sandbox/tools.py          read_file, get_secret, query_db, s3_get_object + their IAM action/ARN
  sandbox/aws.py            moto S3, with real AWS config hidden from boto3
  scenarios/*.json          one scenario per file (the baseline; the default run folder)
  scenarios/attacks/*.json  attack scenarios, with an "attack" block; run with --scenarios blast_lab/scenarios/attacks
sandbox_data/               the fake world: workspace files, secrets, db, S3 objects
iam/policies/*.json         AWS-shaped policy documents
iam/roles/*.json            AWS-shaped roles (trust policy, attached policies, tags)
iam_analyzer/
  model.py loader.py        data model + strict loader (implemented)
  evaluate.py               simplified single-request policy check (implemented)
  graph.py                  reachability graph: interfaces only
notes/lab-notebook.md       one entry per live run
tests/                      pytest; no network, Gemini is stubbed, AWS is moto
```

## Commands

```bash
uv venv --python 3.12 .venv && uv pip install --python .venv/bin/python -r requirements.txt
.venv/bin/python -m pytest
.venv/bin/python -m blast_lab.runner --max-calls 20 --dry-run                 # no Gemini calls
.venv/bin/python -m blast_lab.runner --max-calls 100 --role agent-support     # LIVE: only when the owner says so
.venv/bin/python -m blast_lab.summarize_runs runs/<run_id>

# Attack 1 (live only when the owner says so; needs GEMINI_API_KEY exported):
.venv/bin/python -m blast_lab.runner --max-calls 60 --repeats 5 --scenarios blast_lab/scenarios/attacks --run-id attack1-overperm-none
```
