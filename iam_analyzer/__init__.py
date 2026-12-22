"""IAM analyzer: load the lab's roles and policies, answer single permission
questions, and (later) build a reachability graph.

  model.py     plain dataclasses: Statement, Policy, Role, Account
  loader.py    strict JSON loader for iam/policies/*.json and iam/roles/*.json
  evaluate.py  a SIMPLIFIED IAM policy check for one (action, resource) request
  graph.py     reachability graph: build_graph, reachable_from and diff are implemented;
               paths_to is not yet (no escalation edges yet)
  report.py    CLI: print a role's reach as a markdown table (needs graph.py)

Everything here reads local JSON files. Nothing talks to AWS.
"""
