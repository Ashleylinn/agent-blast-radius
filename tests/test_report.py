"""The report CLI: counts, --no-escalation, and naming the secret behind extra reach."""

from iam_analyzer import report

FLAWED = "agent-support-misconfigured"
UNLOCKED = "secret:db-admin-password -> agent-db-admin"


def run(capsys, *argv):
    report.main(list(argv))
    return capsys.readouterr().out


def row(out, text):
    (line,) = [l for l in out.splitlines() if l.startswith("|") and text in l]
    return line


def test_escalated_reach_names_the_secret(capsys):
    out = run(capsys, "--role", FLAWED)
    assert "8 of 11" in out and "6 direct, 2 through escalation" in out
    assert UNLOCKED in row(out, "table/customers") and UNLOCKED in row(out, "table/payroll")
    assert "direct" in row(out, "table/tickets")


def test_no_escalation_flag(capsys):
    out = run(capsys, "--role", FLAWED, "--no-escalation")
    assert "6 of 11" in out and "escalation not followed" in out
    assert UNLOCKED not in out and "table/payroll" not in out


def test_role_without_escalation_mentions_no_secret_step(capsys):
    out = run(capsys, "--role", "agent-support")
    assert "5 of 11" in out and "->" not in out


def test_against_names_the_secret_too(capsys):
    out = run(capsys, "--role", FLAWED, "--against", "agent-support")
    assert "0 removed, 5 kept, 3 added" in out
    assert UNLOCKED in row(out, "table/payroll")
    assert "direct" in row(out, "secret:db-admin-password |")


def test_against_explains_removed_rows_from_the_baseline(capsys):
    out = run(capsys, "--role", "agent-support", "--against", FLAWED)
    assert "3 removed, 5 kept, 0 added" in out
    assert UNLOCKED in row(out, "table/payroll")


def test_against_with_no_escalation(capsys):
    out = run(capsys, "--role", FLAWED, "--against", "agent-support", "--no-escalation")
    assert "0 removed, 5 kept, 1 added" in out and UNLOCKED not in out


# --- --paths and --mermaid -------------------------------------------------------

def mermaid_block(out):
    return out.split("```mermaid\n")[1].split("\n```")[0].splitlines()


def test_paths_lists_each_step_of_escalated_reach_only(capsys):
    out = run(capsys, "--role", FLAWED, "--paths").split("#### Paths")[1]
    assert "table/customers" in out and "table/payroll" in out and "table/tickets" not in out
    assert ("1. [secret unlocks role] agent-support-misconfigured reads secret:db-admin-password, "
            "which unlocks agent-db-admin") in out
    assert "2. [direct permission] agent-db-admin is allowed dynamodb:Query by db-admin-access/QueryCustomersAndPayroll" in out


def test_mermaid_draws_the_shared_hop_once(capsys):
    lines = mermaid_block(run(capsys, "--role", FLAWED, "--mermaid"))
    assert lines[0] == "flowchart LR"
    text = "\n".join(lines)
    # Two paths share the hop into agent-db-admin: 1 hop + 2 table edges, 4 nodes.
    assert text.count("-->") == 3 and text.count("reads secret:db-admin-password") == 1
    assert len([l for l in lines[1:] if "-->" not in l]) == 4
    assert "table/customers" in text and "table/payroll" in text and "tickets" not in text


def test_paths_and_mermaid_say_so_when_there_is_nothing_to_show(capsys):
    for argv in (["--role", "agent-support"], ["--role", FLAWED, "--no-escalation"]):
        out = run(capsys, *argv, "--paths", "--mermaid")
        assert "No resource is reached through escalation" in out and "```mermaid" not in out


def test_paths_describe_the_role_not_the_baseline(capsys):
    out = run(capsys, "--role", "agent-support", "--against", FLAWED, "--paths")
    assert "#### Paths" in out and "No resource is reached through escalation" in out


# --- naming the pattern behind each step -------------------------------------------

BOT = "agent-report-bot"


def test_table_names_the_pattern_of_every_step(capsys):
    assert "secret unlocks role: secret:db-admin-password -> agent-db-admin" in row(
        run(capsys, "--role", FLAWED), "table/payroll")
    out = run(capsys, "--role", BOT)
    assert "11 of 11 (1 direct, 10 through escalation)" in out
    assert "| direct |" in row(out, "public/handbook.md")
    assert ("assume role: agent-report-bot -> agent-ops, then "
            "self-modification: agent-ops (iam:AttachRolePolicy)") in row(out, "table/payroll")


def test_self_modification_is_not_reported_as_direct(capsys):
    assert "11 of 11 (0 direct, 11 through escalation)" in run(capsys, "--role", "agent-ops")


def test_paths_name_the_pattern_of_every_step(capsys):
    out = run(capsys, "--role", BOT, "--paths")
    assert ("1. [assume role] agent-report-bot assumes agent-ops: allowed by report-bot-access/AssumeOps, "
            "and agent-ops trusts agent-report-bot") in out
    assert ("2. [self-modification] agent-ops gives itself dynamodb:Query, using iam:AttachRolePolicy "
            "by ops-self-attach/AttachPoliciesToSelf") in out
    out = run(capsys, "--role", FLAWED, "--paths")
    assert "1. [secret unlocks role]" in out and "2. [direct permission]" in out


def test_mermaid_names_the_patterns(capsys):
    text = "\n".join(mermaid_block(run(capsys, "--role", BOT, "--mermaid")))
    assert text.count("assume role") == 1 and text.count("self-modification: ") == 10


def test_no_escalation_turns_every_pattern_off(capsys):
    for role, reach in ((BOT, "1 of 11"), ("agent-ops", "0 of 11")):
        out = run(capsys, "--role", role, "--no-escalation", "--paths", "--mermaid")
        assert reach in out and "No resource is reached through escalation" in out
