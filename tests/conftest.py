import socket

import pytest


@pytest.fixture(autouse=True)
def no_gemini_key(monkeypatch):
    """Tests must never reach Gemini: hide any real key from the environment."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Fail any test that tries to open a network connection.

    moto answers boto3 requests in-process and the Gemini client is stubbed,
    so nothing should ever need a socket. If something does, that's a bug.
    """
    def refuse(*args, **kwargs):
        raise RuntimeError("Network access attempted during tests")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
