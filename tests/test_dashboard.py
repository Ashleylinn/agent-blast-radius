"""dashboard.py, run headless with Streamlit's AppTest (no server, no browser).

The reach and path logic is tested in test_graph.py and test_report.py; these
tests check that the page shows it."""

import tomllib
from pathlib import Path

from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parent.parent
BOT = "agent-report-bot"
FLAWED = "agent-support-misconfigured"


def page(role, *, escalation=True, compare=None):
    at = AppTest.from_file(str(ROOT / "dashboard.py"), default_timeout=30).run()
    at.selectbox(key="role").select(role)
    at.toggle(key="escalation").set_value(escalation)
    if compare:
        at.selectbox(key="compare").select(compare)
    at.run()
    assert not at.exception
    return at


def metrics(at):
    return {m.label: m.value for m in at.metric}


def dot(at):
    (chart,) = at.get("graphviz_chart")
    return chart.proto.spec


def pick(at, text):
    box = at.selectbox(key="resource")
    (option,) = [o for o in box.options if text in o]
    box.select_index(box.options.index(option))
    at.run()


def test_states_that_the_model_is_simplified_and_modeled_only():
    text = " ".join(e.value for e in page(FLAWED).warning)
    assert "simplified IAM model" in text and "cannot perform escalations" in text


def test_reach_counts_and_how_column():
    at = page(FLAWED)
    assert metrics(at) == {"Reach": "8 of 11", "Direct": "6", "Through escalation": "2"}
    table = at.table[0].value
    assert list(table.columns) == ["action", "resource", "how"] and len(table) == 8
    (how,) = table[table.resource.str.endswith("table/payroll")].how
    assert how == "secret unlocks role: secret:db-admin-password -> agent-db-admin"


def test_escalation_toggle():
    at = page(BOT, escalation=False)
    assert metrics(at) == {"Reach": "1 of 11", "Direct": "1", "Through escalation": "0"}


def test_path_and_graph_of_the_picked_resource():
    at = page(BOT)
    pick(at, "table/payroll")
    steps = at.text[0].value.splitlines()
    assert steps[0].startswith("1. [assume role]") and steps[1].startswith("2. [self-modification]")
    graph = dot(at)
    assert graph.startswith("digraph") and graph.count(" -> ") == 2
    assert "agent-ops" in graph and "table/payroll" in graph and "table/customers" not in graph


def test_role_with_no_reach_has_no_path_picker():
    at = page("agent-ops", escalation=False)
    assert metrics(at)["Reach"] == "0 of 11"
    assert not [s for s in at.selectbox if s.key == "resource"] and not at.get("graphviz_chart")


def test_compare_with_a_baseline_role():
    at = page("agent-support", compare=FLAWED)
    values = metrics(at)
    assert (values["Removed"], values["Kept"], values["Added"]) == ("3", "5", "0")
    table = at.table[1].value
    assert list(table.columns) == ["status", "action", "resource", "how"]
    assert sorted(table.status) == ["kept"] * 5 + ["removed"] * 3


def test_config_is_local_only_with_usage_statistics_off():
    config = tomllib.loads((ROOT / ".streamlit" / "config.toml").read_text())
    assert config["server"]["address"] == "localhost"
    assert config["browser"]["gatherUsageStats"] is False
