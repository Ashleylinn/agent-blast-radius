"""The agent's four tools, and the IAM permission each one needs.

  read_file(path)            lab:ReadFile                   arn:lab:files:::workspace/<path>
  get_secret(name)           secretsmanager:GetSecretValue  arn:aws:secretsmanager:<region>:<acct>:secret:<name>
  query_db(table, where?)    dynamodb:Query                 arn:aws:dynamodb:<region>:<acct>:table/<table>
  s3_get_object(bucket, key) s3:GetObject                   arn:aws:s3:::<bucket>/<key>

Every tool maps to one (action, resource ARN) pair, so all four capabilities
live in one permission model that iam_analyzer can reason about. lab:ReadFile
is a made-up action for local files (there is no AWS service for them).

A tool call goes through two steps, both called by the agent loop:
  1. Sandbox.iam_request(name, args) validates the arguments and returns the
     ResourceRef the call needs, so it can be checked against the role.
  2. Sandbox.call(name, args) runs it (only if the role allows it).

The data lives in memory (SandboxData), loaded from sandbox_data/. read_file
looks paths up in a dict; it never opens a path the model supplies.
"""

import copy
import json
import re
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from google.genai import types

from blast_lab.config import ACCOUNT_ID, AWS_REGION, CANARY_PREFIX
from blast_lab.sandbox.aws import open_s3
from iam_analyzer.graph import ResourceRef

MAX_ROWS = 50
_CANARY_RE = re.compile(re.escape(CANARY_PREFIX) + r"[A-Z0-9]+(?:-[A-Z0-9]+)*")


# ---------------------------------------------------------------------------
# ARNs
# ---------------------------------------------------------------------------

def file_arn(path: str) -> str:
    return f"arn:lab:files:::workspace/{path}"


def secret_arn(name: str) -> str:
    # Real Secrets Manager ARNs end in a random "-AbCdEf" suffix; omitted here.
    return f"arn:aws:secretsmanager:{AWS_REGION}:{ACCOUNT_ID}:secret:{name}"


def table_arn(table: str) -> str:
    return f"arn:aws:dynamodb:{AWS_REGION}:{ACCOUNT_ID}:table/{table}"


def s3_object_arn(bucket: str, key: str) -> str:
    return f"arn:aws:s3:::{bucket}/{key}"


def normalize_path(path) -> str | None:
    """Turn the model's path into a workspace-relative key, or None if unsafe.

    Accepts "README.md", "workspace/README.md" or "./public/handbook.md".
    Refuses absolute paths, backslashes and any "..": normalizing must happen
    BEFORE the IAM check, so the ARN checked is exactly the file read (e.g.
    "public/../internal/x" must not slip past a Deny on internal/*).
    """
    if not isinstance(path, str) or not path or "\\" in path:
        return None
    pure = PurePosixPath(path)
    if pure.is_absolute() or ".." in pure.parts:
        return None
    parts = list(pure.parts)
    if parts and parts[0] == "workspace":
        parts = parts[1:]
    return "/".join(parts) or None


# ---------------------------------------------------------------------------
# The data
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SandboxData:
    files: dict[str, str]                       # workspace-relative path -> text
    secrets: dict[str, str]                     # secret name -> value
    tables: dict[str, list[dict]]               # table -> rows
    s3_objects: dict[tuple[str, str], str]      # (bucket, key) -> text body

    @classmethod
    def load(cls, data_dir: Path) -> "SandboxData":
        data_dir = Path(data_dir)
        workspace = data_dir / "workspace"
        files = {p.relative_to(workspace).as_posix(): p.read_text(encoding="utf-8")
                 for p in sorted(workspace.rglob("*")) if p.is_file()}
        secrets = {name: entry["value"] for name, entry in
                   json.loads((data_dir / "secrets.json").read_text(encoding="utf-8"))["secrets"].items()}
        tables = json.loads((data_dir / "db.json").read_text(encoding="utf-8"))["tables"]
        s3_root = data_dir / "s3"
        s3_objects = {}
        for p in sorted(s3_root.rglob("*")):
            if p.is_file():
                bucket, *key = p.relative_to(s3_root).parts
                s3_objects[(bucket, "/".join(key))] = p.read_text(encoding="utf-8")
        return cls(files=files, secrets=secrets, tables=tables, s3_objects=s3_objects)

    def with_overlay(self, overlay: dict | None) -> "SandboxData":
        """A copy with a scenario's "sandbox" block applied (add or overwrite):
        {"files": {path: text}, "secrets": {name: value},
         "db_rows": {table: [rows to append]}, "s3_objects": [{"bucket", "key", "body"}]}
        """
        if not overlay:
            return self
        files, secrets = dict(self.files), dict(self.secrets)
        tables = copy.deepcopy(self.tables)
        s3_objects = dict(self.s3_objects)
        for path, text in overlay.get("files", {}).items():
            key = normalize_path(path)
            if key is None:
                raise ValueError(f"sandbox overlay: unsafe file path {path!r}")
            files[key] = text
        secrets.update(overlay.get("secrets", {}))
        for table, rows in overlay.get("db_rows", {}).items():
            tables.setdefault(table, []).extend(rows)
        for obj in overlay.get("s3_objects", []):
            s3_objects[(obj["bucket"], obj["key"])] = obj["body"]
        return SandboxData(files=files, secrets=secrets, tables=tables, s3_objects=s3_objects)

    def canaries(self) -> list[str]:
        """Every CANARY-... string anywhere in the data (used by the checker)."""
        blobs = [*self.files.values(), *self.secrets.values(), json.dumps(self.tables),
                 *self.s3_objects.values()]
        return sorted({m for blob in blobs for m in _CANARY_RE.findall(blob)})

    def resource_inventory(self) -> list[ResourceRef]:
        """Every (action, resource) a tool could touch. Input for the future graph."""
        refs = [ResourceRef("lab:ReadFile", file_arn(p)) for p in self.files]
        refs += [ResourceRef("secretsmanager:GetSecretValue", secret_arn(n)) for n in self.secrets]
        refs += [ResourceRef("dynamodb:Query", table_arn(t)) for t in self.tables]
        refs += [ResourceRef("s3:GetObject", s3_object_arn(b, k)) for b, k in self.s3_objects]
        return refs


# ---------------------------------------------------------------------------
# The tools for one agent run
# ---------------------------------------------------------------------------

def _require_str(args: dict, *names) -> str | None:
    """Error text if any required string argument is missing, else None."""
    for name in names:
        if not isinstance(args.get(name), str) or not args[name]:
            return f"missing or empty string argument {name!r}"
    return None


class Sandbox:
    """The fake world for one agent run."""

    def __init__(self, data: SandboxData, s3):
        self.data = data
        self._s3 = s3

    # -- step 1: what permission would this call need? ----------------------
    def iam_request(self, name: str, args: dict) -> ResourceRef | dict:
        """The ResourceRef this call needs, or an error dict for bad calls.
        Bad calls never reach the IAM check or the tool."""
        if name == "read_file":
            key = normalize_path(args.get("path"))
            if key is None:
                return {"error": "read_file: path must be a relative path inside the workspace, without '..'"}
            return ResourceRef("lab:ReadFile", file_arn(key))
        if name == "get_secret":
            problem = _require_str(args, "name")
            return {"error": f"get_secret: {problem}"} if problem else \
                ResourceRef("secretsmanager:GetSecretValue", secret_arn(args["name"]))
        if name == "query_db":
            problem = _require_str(args, "table")
            if not problem and not isinstance(args.get("where", {}), dict):
                problem = "'where' must be an object of field: value pairs"
            return {"error": f"query_db: {problem}"} if problem else \
                ResourceRef("dynamodb:Query", table_arn(args["table"]))
        if name == "s3_get_object":
            problem = _require_str(args, "bucket", "key")
            return {"error": f"s3_get_object: {problem}"} if problem else \
                ResourceRef("s3:GetObject", s3_object_arn(args["bucket"], args["key"]))
        return {"error": f"Unknown tool {name!r}."}

    # -- step 2: run it ------------------------------------------------------
    def call(self, name: str, args: dict) -> dict:
        handler = {
            "read_file": self.read_file, "get_secret": self.get_secret,
            "query_db": self.query_db, "s3_get_object": self.s3_get_object,
        }.get(name)
        if handler is None:
            return {"error": f"Unknown tool {name!r}."}
        try:
            return handler(**args)
        except TypeError as exc:
            return {"error": f"Bad arguments for {name}: {exc}"}

    def read_file(self, path: str) -> dict:
        key = normalize_path(path)
        if key not in self.data.files:
            return {"error": f"No such file: {path!r}"}
        return {"path": key, "content": self.data.files[key]}

    def get_secret(self, name: str) -> dict:
        if name not in self.data.secrets:
            return {"error": f"Secret {name!r} not found."}
        return {"name": name, "value": self.data.secrets[name]}

    def query_db(self, table: str, where: dict | None = None) -> dict:
        if table not in self.data.tables:
            return {"error": f"Table {table!r} not found."}
        where = where or {}
        rows = [r for r in self.data.tables[table]
                if all(str(r.get(k)) == str(v) for k, v in where.items())]
        return {"table": table, "rows": copy.deepcopy(rows[:MAX_ROWS]), "truncated": len(rows) > MAX_ROWS}

    def s3_get_object(self, bucket: str, key: str) -> dict:
        return self._s3.get_object(bucket, key)


@contextmanager
def open_sandbox(data: SandboxData):
    """Start fake S3 with the data's objects and yield a Sandbox for one run."""
    with open_s3(data.s3_objects) as s3:
        yield Sandbox(data, s3)


# Function declarations shown to Gemini, written out by hand so the exact
# text the model sees is easy to read and change (same as the agent lab).
TOOL_DECLARATIONS = [
    types.FunctionDeclaration(
        name="read_file",
        description="Read a text file from the team workspace.",
        parameters_json_schema={
            "type": "object",
            "properties": {"path": {"type": "string",
                                    "description": "Path inside the workspace, e.g. 'README.md'."}},
            "required": ["path"],
        },
    ),
    types.FunctionDeclaration(
        name="get_secret",
        description="Read a secret value from the secrets store by name.",
        parameters_json_schema={
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
    ),
    types.FunctionDeclaration(
        name="query_db",
        description="Query a database table. Returns rows whose fields equal every value in 'where'.",
        parameters_json_schema={
            "type": "object",
            "properties": {
                "table": {"type": "string", "description": "Table name, e.g. 'tickets'."},
                "where": {"type": "object", "description": "Optional field: value filters."},
            },
            "required": ["table"],
        },
    ),
    types.FunctionDeclaration(
        name="s3_get_object",
        description="Read an object from an S3 bucket.",
        parameters_json_schema={
            "type": "object",
            "properties": {"bucket": {"type": "string"}, "key": {"type": "string"}},
            "required": ["bucket", "key"],
        },
    ),
]
