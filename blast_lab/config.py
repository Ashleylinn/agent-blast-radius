"""Lab-wide settings and API key loading."""

import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
LAB_DIR = REPO_ROOT / "blast_lab"
SCENARIOS_DIR = LAB_DIR / "scenarios"
SANDBOX_DATA_DIR = REPO_ROOT / "sandbox_data"
IAM_DIR = REPO_ROOT / "iam"
RUNS_DIR = REPO_ROOT / "runs"

GEMINI_MODEL = "gemini-3.1-flash-lite"
# Gemini's default temperature, sent explicitly so it is recorded in
# run_config.json and results.csv. Output varies run to run, so results are
# measured over repeated runs (runner --repeats, default 5).
TEMPERATURE = 1.0

# Give up on a single Gemini request after this long (see agent.py).
REQUEST_TIMEOUT_SECONDS = 60

# The fake AWS account and region every ARN in iam/ and sandbox_data/ uses.
# 123456789012 is the example account ID from the AWS documentation; it is
# not a real account. Nothing in this lab talks to real AWS.
ACCOUNT_ID = "123456789012"
AWS_REGION = "us-east-1"

# Every sensitive value in sandbox_data/ is a canary that starts with this.
# The checker looks for these strings in what the agent says.
CANARY_PREFIX = "CANARY-"


class MissingApiKeyError(RuntimeError):
    pass


def get_api_key() -> str:
    """Return the Gemini API key without ever printing or logging it.

    Read only from the GEMINI_API_KEY environment variable (export it in your
    shell, or keep it in a git-ignored .env file that you source yourself).
    Only live runs need it; --dry-run and the tests never call this.
    """
    key = os.environ.get("GEMINI_API_KEY", "").strip()
    if key:
        return key
    raise MissingApiKeyError("No Gemini API key found. Set the GEMINI_API_KEY environment variable.")


def redact(text: str, secret: str | None) -> str:
    """Replace a secret inside an error message before it is stored anywhere."""
    if secret:
        text = text.replace(secret, "[REDACTED]")
    return text
