"""Blast-radius lab: a tool-using agent that runs under an IAM role.

Adapted from the prompt-injection agent lab (agent loop, scenario/checker/
runner structure, defense hooks). Everything is local and fake: files,
secrets and the database are JSON in sandbox_data/, S3 is moto (in-process
fake AWS), and the role's permissions come from iam/*.json. See CLAUDE.md.
"""
