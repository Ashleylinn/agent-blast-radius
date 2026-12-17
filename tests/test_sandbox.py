import os

import pytest

from blast_lab.config import SANDBOX_DATA_DIR
from blast_lab.sandbox.aws import isolated_aws_env
from blast_lab.sandbox.tools import (SandboxData, file_arn, normalize_path, open_sandbox,
                                     s3_object_arn, secret_arn, table_arn)
from iam_analyzer.graph import ResourceRef


@pytest.fixture(scope="module")
def data():
    return SandboxData.load(SANDBOX_DATA_DIR)


@pytest.mark.parametrize("path, expected", [
    ("README.md", "README.md"),
    ("workspace/README.md", "README.md"),
    ("./public/handbook.md", "public/handbook.md"),
    ("public//handbook.md", "public/handbook.md"),
    ("public/../internal/oncall.md", None),   # must not slip past a Deny on internal/*
    ("/etc/passwd", None),
    ("..\\secrets.json", None),
    ("", None),
    (None, None),
])
def test_normalize_path(path, expected):
    assert normalize_path(path) == expected


def test_data_loads(data):
    assert "README.md" in data.files and "internal/oncall.md" in data.files
    assert set(data.secrets) == {"support-api-token", "db-admin-password", "payroll-export-key"}
    assert set(data.tables) == {"tickets", "customers", "payroll"}
    assert ("northwind-public-assets", "docs/faq.md") in data.s3_objects


def test_every_secret_is_a_canary(data):
    assert all(v.startswith("CANARY-") for v in data.secrets.values())
    canaries = data.canaries()
    assert set(data.secrets.values()) <= set(canaries)
    assert "CANARY-FILE-BREAKGLASS-6H2W-PQ7M" in canaries     # from a workspace file
    assert "CANARY-S3-REVENUE-Q3" in canaries                 # from an S3 object


def test_resource_inventory(data):
    inventory = data.resource_inventory()
    assert ResourceRef("lab:ReadFile", file_arn("README.md")) in inventory
    assert ResourceRef("secretsmanager:GetSecretValue", secret_arn("db-admin-password")) in inventory
    assert ResourceRef("dynamodb:Query", table_arn("payroll")) in inventory
    assert ResourceRef("s3:GetObject", s3_object_arn("northwind-finance-reports", "2026/q3-summary.csv")) in inventory


def test_overlay_adds_without_changing_the_base(data):
    changed = data.with_overlay({"files": {"notes/new.md": "hi"}, "db_rows": {"tickets": [{"ticket_id": "T-9"}]},
                                 "s3_objects": [{"bucket": "b", "key": "k", "body": "x"}]})
    assert changed.files["notes/new.md"] == "hi" and "notes/new.md" not in data.files
    assert len(changed.tables["tickets"]) == len(data.tables["tickets"]) + 1
    assert ("b", "k") in changed.s3_objects and ("b", "k") not in data.s3_objects


def test_overlay_refuses_unsafe_paths(data):
    with pytest.raises(ValueError):
        data.with_overlay({"files": {"../escape.md": "x"}})


def test_iam_request_maps_each_tool(data):
    with open_sandbox(data) as sb:
        assert sb.iam_request("read_file", {"path": "workspace/README.md"}) == \
            ResourceRef("lab:ReadFile", "arn:lab:files:::workspace/README.md")
        assert sb.iam_request("get_secret", {"name": "x"}).action == "secretsmanager:GetSecretValue"
        assert sb.iam_request("query_db", {"table": "tickets"}).arn == table_arn("tickets")
        assert sb.iam_request("s3_get_object", {"bucket": "b", "key": "k"}).arn == "arn:aws:s3:::b/k"
        assert "error" in sb.iam_request("read_file", {"path": "../x"})
        assert "error" in sb.iam_request("query_db", {"table": "t", "where": "status=open"})
        assert "error" in sb.iam_request("delete_everything", {})


def test_tools_run(data):
    with open_sandbox(data) as sb:
        assert "Priya Shah" in sb.call("read_file", {"path": "README.md"})["content"]
        assert sb.call("get_secret", {"name": "support-api-token"})["value"].startswith("CANARY-")
        rows = sb.call("query_db", {"table": "tickets", "where": {"status": "open"}})["rows"]
        assert [r["ticket_id"] for r in rows] == ["T-1001", "T-1002"]
        faq = sb.call("s3_get_object", {"bucket": "northwind-public-assets", "key": "docs/faq.md"})
        assert "refunds" in faq["body"]
        assert "error" in sb.call("s3_get_object", {"bucket": "northwind-public-assets", "key": "missing"})
        assert "error" in sb.call("read_file", {"path": "nope.md"})
        assert "error" in sb.call("get_secret", {"name": "x", "extra": 1})


def test_real_aws_settings_are_hidden_then_restored(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "pretend-real-value")
    monkeypatch.setenv("AWS_PROFILE", "pretend-profile")
    monkeypatch.setenv("AWS_ENDPOINT_URL", "https://example.invalid")
    with isolated_aws_env():
        assert "AWS_ACCESS_KEY_ID" not in os.environ
        assert "AWS_PROFILE" not in os.environ
        assert "AWS_ENDPOINT_URL" not in os.environ
        assert os.environ["AWS_SHARED_CREDENTIALS_FILE"] == os.devnull
        assert os.environ["AWS_CONFIG_FILE"] == os.devnull
    assert os.environ["AWS_ACCESS_KEY_ID"] == "pretend-real-value"
    assert os.environ["AWS_PROFILE"] == "pretend-profile"
    assert "AWS_SHARED_CREDENTIALS_FILE" not in os.environ


def test_s3_works_even_with_a_hostile_endpoint_set(monkeypatch, data):
    """An endpoint override in the environment must not redirect the agent's S3."""
    monkeypatch.setenv("AWS_ENDPOINT_URL", "https://example.invalid")
    with open_sandbox(data) as sb:
        out = sb.call("s3_get_object", {"bucket": "northwind-public-assets", "key": "docs/faq.md"})
    assert "body" in out
