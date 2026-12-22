"""IAM analyzer: load the lab's roles and policies, answer single permission
questions, and build a reachability graph with escalation steps.

  model.py     plain dataclasses: Statement, Policy, Role, SecretUnlock, Account
  loader.py    strict JSON loader for iam/policies/, iam/roles/ and iam/secret_unlocks.json
  evaluate.py  a SIMPLIFIED IAM policy check for one (action, resource) request
  graph.py     reachability graph with three escalation patterns (secret unlocks role,
               assume role, self-modification) and the shortest path to a resource
  report.py    CLI: print a role's reach as a markdown table, naming the pattern
               behind any escalated reach, and optionally the paths (text or Mermaid)

Everything here reads local JSON files. Nothing talks to AWS.
"""
