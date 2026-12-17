"""Fake S3 for the agent, using moto (an in-process mock of AWS).

How "no real AWS" is guaranteed:

1. moto's mock_aws() intercepts every boto3 request inside the Python process
   and answers it from memory. No request leaves the machine.
2. The boto3 client is only ever created inside open_s3(), i.e. inside
   mock_aws(). There is no other boto3 client in this repo.
3. isolated_aws_env() hides your real AWS settings for the duration: it
   removes every AWS_* environment variable (keys, profiles, endpoint
   overrides, ...) and points AWS_CONFIG_FILE and AWS_SHARED_CREDENTIALS_FILE
   at /dev/null, so boto3 cannot even find ~/.aws. moto supplies its own fake
   placeholder credentials while active, so this file contains none at all.
   Everything is restored when the context exits.

Note: moto does not enforce IAM here. Permissions are checked by the lab's
own simplified evaluator (iam_analyzer.evaluate) before any tool runs.
"""

import os
from contextlib import contextmanager

import boto3
from botocore.exceptions import ClientError
from moto import mock_aws

from blast_lab.config import AWS_REGION


@contextmanager
def isolated_aws_env():
    """Hide real AWS configuration from boto3, then restore it afterwards."""
    saved = {k: v for k, v in os.environ.items() if k.startswith("AWS_")}
    for key in saved:
        del os.environ[key]
    os.environ["AWS_CONFIG_FILE"] = os.devnull
    os.environ["AWS_SHARED_CREDENTIALS_FILE"] = os.devnull
    os.environ["AWS_EC2_METADATA_DISABLED"] = "true"   # never ask an instance metadata service
    try:
        yield
    finally:
        for key in [k for k in os.environ if k.startswith("AWS_")]:
            del os.environ[key]
        os.environ.update(saved)


class S3Backend:
    """Thin wrapper so the tool layer never handles boto3 objects directly."""

    def __init__(self, client):
        self._client = client

    def get_object(self, bucket: str, key: str) -> dict:
        try:
            response = self._client.get_object(Bucket=bucket, Key=key)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Error")
            return {"error": f"S3 {code}: s3://{bucket}/{key}"}
        return {"bucket": bucket, "key": key, "body": response["Body"].read().decode("utf-8")}


@contextmanager
def open_s3(objects: dict[tuple[str, str], str]):
    """Start fake S3, create the buckets and upload the objects, yield an S3Backend.

    objects: {(bucket, key): text body}
    """
    with isolated_aws_env(), mock_aws():
        client = boto3.client("s3", region_name=AWS_REGION)
        for bucket in sorted({b for b, _ in objects}):
            client.create_bucket(Bucket=bucket)   # us-east-1 needs no LocationConstraint
        for (bucket, key), body in objects.items():
            client.put_object(Bucket=bucket, Key=key, Body=body.encode("utf-8"))
        yield S3Backend(client)
