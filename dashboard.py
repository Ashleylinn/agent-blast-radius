"""A local Streamlit page for the IAM analyzer.

    .venv/bin/streamlit run dashboard.py

Run it from the project folder, so that .streamlit/config.toml applies
(localhost only, usage statistics off).

This file only draws the page. Reach, paths and the comparison come from
iam_analyzer/graph.py, and the wording from iam_analyzer/report.py, so the page
and the command line report always agree. It reads local files only: no model
calls, no AWS, no API key.
"""

import json

import streamlit as st

from blast_lab.config import ACCOUNT_ID, IAM_DIR, SANDBOX_DATA_DIR
from blast_lab.sandbox.tools import SandboxData
from iam_analyzer import report
from iam_analyzer.graph import build_graph, diff
from iam_analyzer.loader import load_account

NO_COMPARISON = "(none)"


def path_dot(path) -> str:
    """One path as a Graphviz graph. json.dumps gives the quoting DOT expects."""
    q = json.dumps
    lines = ["digraph path {", "  rankdir=LR;"]
    for node in dict.fromkeys(n for e in path for n in (e.source, e.target)):
        shape = "box" if node.kind == "principal" else "cylinder"   # roles, resources
        lines.append(f"  {q(node.arn)} [label={q(report._name(node))}, shape={shape}];")
    for e in path:
        lines.append(f"  {q(e.source.arn)} -> {q(e.target.arn)} [label={q(report.edge_label(e))}];")
    return "\n".join(lines + ["}"])


def rows(graph, role, refs, **extra) -> list[dict]:
    # Short resource names (no ARN prefix) leave room for "how". The path picker shows full ARNs.
    return [{**extra, "action": r.action, "resource": report._name(r), "how": report.how(graph, role, r)}
            for r in report._ordered(refs)]


st.set_page_config(page_title="IAM reach", layout="wide")
st.title("What can this role reach?")
st.warning("This is a simplified IAM model, not what real AWS would allow. Escalation is modeled "
           "only: the agent has no tool for switching role or changing policies, so it cannot "
           "perform escalations in a run.")

account = load_account(IAM_DIR, ACCOUNT_ID)
inventory = SandboxData.load(SANDBOX_DATA_DIR).resource_inventory()
names = sorted(account.roles)

role = account.role(st.sidebar.selectbox("Role", names, key="role"))
escalation = st.sidebar.toggle("Follow escalation", value=True, key="escalation")
compare = st.sidebar.selectbox("Compare with (baseline)", [NO_COMPARISON, *names], key="compare")

graph = build_graph(account, inventory, escalation=escalation)
reached = graph.reachable_from(role.arn)
direct = sum(report.is_direct(graph.paths_to(role.arn, r)) for r in reached)

st.header(f"Reach of {role.name}")
for column, (label, value) in zip(st.columns(3), [
        ("Reach", f"{len(reached)} of {len(inventory)}"), ("Direct", str(direct)),
        ("Through escalation", str(len(reached) - direct))]):
    column.metric(label, value)
if not escalation:
    st.caption("Escalation is off: only the role's own permissions are counted.")

if reached:
    st.table(rows(graph, role, reached), hide_index=True)   # st.table wraps long "how" text
    st.caption('"how" shows one shortest route. There may be others.')

    st.header("Path to one resource")
    ref = st.selectbox("Reached resource", report._ordered(reached), key="resource",
                       format_func=lambda r: f"{r.action} on {r.arn}")
    path = graph.paths_to(role.arn, ref)
    st.text("\n".join(f"{n}. {report.describe_step(e)}" for n, e in enumerate(path, 1)))
    st.graphviz_chart(path_dot(path))
else:
    st.info(f"{role.name} reaches nothing with these settings, so there is no path to show.")

if compare != NO_COMPARISON:
    baseline = account.role(compare)
    result = diff(graph.reachable_from(baseline.arn), reached)
    st.header(f"{role.name} against {baseline.name}")
    st.caption(f"Removed: {baseline.name} reaches it and {role.name} does not. Added is the reverse. "
               f'For removed rows, "how" describes how {baseline.name} reaches it.')
    for column, status in zip(st.columns(3), ("removed", "kept", "added")):
        column.metric(status.capitalize(), str(len(getattr(result, status))))
    changes = [row for status, holder in (("removed", baseline), ("kept", role), ("added", role))
               for row in rows(graph, holder, getattr(result, status), status=status)]
    if changes:
        st.table(changes, hide_index=True)
