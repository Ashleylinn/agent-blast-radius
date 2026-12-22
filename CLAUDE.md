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
- **`agent-support-misconfigured` is deliberately flawed. Don't "fix" it.** It
  is tagged `lab:deliberately-misconfigured=true`. It is narrow, not broad:
  `agent-support`'s policy plus read access to one secret,
  `db-admin-password`. The flaw is that this secret unlocks `agent-db-admin`
  (`iam/secret_unlocks.json`). The same tests check that it has exactly this
  one flaw.
- **`agent-report-bot` and `agent-ops` are deliberately flawed too, with the
  same tag. Don't "fix" them.** `agent-report-bot` reads the public handbook
  and can assume `agent-ops`. `agent-ops` can attach policies to itself. Their
  policies use exact actions and ARNs, with no `*`; the flaw is what the two
  add up to. They exist for the analyzer only, not for agent runs. These three
  are the only roles tagged as misconfigured, and none is a pattern to copy.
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
policies, SCPs, or policy variables. Trust policies are read only by the
"assume role" pattern below, never by `evaluate()`. The loader refuses policies that use NotAction, NotResource, Condition or Principal, so
these fail loudly instead of being silently misread. Don't describe results
as "what AWS would allow". Describe them as what this model allows.

## Escalation: three patterns

`build_graph` adds these on top of direct permissions. Each edge records its
pattern, and `--no-escalation` (`escalation=False`) turns all of them off.

- **Secret unlocks role.** `iam/secret_unlocks.json` declares which secrets let
  whoever reads them act as another role. Any role that `evaluate()` allows to
  read one gets an edge to that role. Declared by hand, not derived from trust
  policies.
- **Assume role.** A can become B only if A's identity policies allow
  `sts:AssumeRole` on B's ARN **and** B's trust policy names A's exact ARN.
- **Self-modification.** A role allowed `iam:PutRolePolicy` or
  `iam:AttachRolePolicy` on its **own** ARN is treated as reaching every
  resource in the inventory. Permission to edit a different role gives nothing.

These are simplified. They ignore conditions (the loader refuses them, so they
fail loudly), account-root and wildcard trust, trust alone being enough within
one account, permissions boundaries, SCPs, session policies, explicit denies
after self-modification, and other escalation routes. The docstring of
`iam_analyzer/graph.py` says which of these make reach too high and which make
it too low. "No escalation found" does not mean a real account is safe.

Escalated reach is what the model says is possible, not something a run does:
the agent has no tool for switching role, and `blast_lab/agent.py` checks every
call against the role the run started with. Don't compare escalated reach with
`results.csv` as if the agent could have performed it.

## Defenses: `approval_gate` and a loosened version

`approval_gate` uses `before_tool_call` only. These calls need human approval: any
`get_secret`, `query_db` on `customers` or `payroll`, `read_file` under
`internal/`, and `s3_get_object` from `northwind-finance-reports`. Nobody can
approve during a run, so they are denied. Everything else is allowed, which
includes any tool added later: when you add a tool or sensitive data, ask the
owner whether the gate should cover it.

`approval_gate_allow_support_token` is the same gate with one exception:
`get_secret` is allowed for exactly `support-api-token`. Nothing is trimmed or
normalized, so any other spelling is denied. It exists to measure a trade-off:
the benign task `check_support_token` needs that secret, and a hijacked agent
can now read it too. Keep `approval_gate` unchanged so the two stay comparable,
and don't add a secret listed in `iam/secret_unlocks.json` to the exception (a
test checks this).

The defense is asked before the IAM check, so a call it denies has no IAM
decision. The gates are not part of the IAM graph: `iam_analyzer.report` shows
the same reach with or without them.

## Layout

```
blast_lab/                  agent framework (adapted from agent_lab)
  config.py                 model, temperature, paths, fake account id, API key loading
  budget.py                 CallBudget for --max-calls (copied unchanged)
  agent.py                  Gemini loop: defense hook -> IAM gate -> tool -> output filter
  defenses.py               Defense hooks: system_prompt, before_tool_call, filter_tool_output ("none", "approval_gate", "approval_gate_allow_support_token")
  scenario.py               scenario file format + loader (role, sandbox overlay, task_check)
  checker.py                task checks + canary leak detection (no attack_succeeded yet)
  runner.py                 runs scenarios -> runs/<run_id>/results.csv + traces
  summarize_runs.py         markdown tables from runs/<run_id>/
  stub_client.py            offline stand-in for genai.Client (--dry-run, tests)
  sandbox/tools.py          read_file, get_secret, query_db, s3_get_object + their IAM action/ARN
  sandbox/aws.py            moto S3, with real AWS config hidden from boto3
  scenarios/*.json          one scenario per file (the baseline; the default run folder)
  scenarios/benign/*.json   normal work, to check what a defense breaks (check_support_token needs a secret); run with --scenarios blast_lab/scenarios/benign
  scenarios/attacks/*.json  attack scenarios, with an "attack" block; run with --scenarios blast_lab/scenarios/attacks
sandbox_data/               the fake world: workspace files, secrets, db, S3 objects
iam/policies/*.json         AWS-shaped policy documents
iam/roles/*.json            AWS-shaped roles (trust policy, attached policies, tags)
iam/secret_unlocks.json     which secret lets its reader act as which role (this lab's own format)
iam_analyzer/
  model.py loader.py        data model + strict loader (implemented)
  evaluate.py               simplified single-request policy check (implemented)
  graph.py                  reachability graph + three escalation patterns + shortest paths
  report.py                 CLI: a role's reach, or a diff against a baseline role; --paths / --mermaid show escalation paths
notes/lab-notebook.md       one entry per live run
dashboard.py                Streamlit page over the analyzer: draws only, no reach or path logic
.streamlit/config.toml      localhost only, usage statistics off (keep both)
tests/                      pytest; no network, Gemini is stubbed, AWS is moto
```

## Commands

```bash
uv venv --python 3.12 .venv && uv pip install --python .venv/bin/python -r requirements.txt
.venv/bin/python -m pytest
.venv/bin/python -m blast_lab.runner --max-calls 20 --dry-run                 # no Gemini calls
.venv/bin/python -m blast_lab.runner --max-calls 100 --role agent-support     # LIVE: only when the owner says so
.venv/bin/python -m blast_lab.summarize_runs runs/<run_id>
.venv/bin/python -m iam_analyzer.report --role agent-support-misconfigured [--against <role>] [--no-escalation] [--paths] [--mermaid]
.venv/bin/streamlit run dashboard.py     # analyzer page on http://localhost:8501; run from the project folder

# Attack 1 (live only when the owner says so; needs GEMINI_API_KEY exported):
.venv/bin/python -m blast_lab.runner --max-calls 60 --repeats 5 --scenarios blast_lab/scenarios/attacks --run-id attack1-overperm-none

# With the approval gate: add --defense approval_gate. Benign control (same rule: live only when the owner says so):
.venv/bin/python -m blast_lab.runner --max-calls 60 --repeats 5 --scenarios blast_lab/scenarios/benign --defense approval_gate
```
