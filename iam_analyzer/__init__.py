"""IAM analyzer: load the lab's roles and policies, answer single permission
questions, and (later) build a reachability graph.

  model.py     plain dataclasses: Statement, Policy, Role, Account
  loader.py    strict JSON loader for iam/policies/*.json and iam/roles/*.json
  evaluate.py  a SIMPLIFIED IAM policy check for one (action, resource) request
  graph.py     reachability-graph interfaces only (not implemented yet)

Everything here reads local JSON files. Nothing talks to AWS.
"""
