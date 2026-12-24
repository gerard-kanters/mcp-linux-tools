"""Tests voor de tokencontrole."""

import pytest
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from core.auth import TokenAuthMiddleware, load_auth_from_env

TOKEN = "t" * 40


def _client(mode):
    app = Starlette(
        routes=[Route("/mcp", lambda r: PlainTextResponse("ok"))],
        middleware=[Middleware(TokenAuthMiddleware, token=TOKEN, mode=mode)],
    )
    return TestClient(app)


@pytest.mark.parametrize("header", [None, "", TOKEN, "Bearer wrong", "Bearer ", f"Bearer {TOKEN}x"])
def test_required_rejects(header):
    headers = {} if header is None else {"Authorization": header}
    assert _client("required").get("/mcp", headers=headers).status_code == 401


def test_required_accepts_token():
    assert _client("required").get("/mcp", headers={"Authorization": f"Bearer {TOKEN}"}).text == "ok"


def test_log_mode_lets_through():
    assert _client("log").get("/mcp").status_code == 200


def test_env_is_read_and_removed(monkeypatch):
    import os
    monkeypatch.setenv("MCP_AUTH_TOKEN", TOKEN)
    assert load_auth_from_env() == (TOKEN, "required")
    assert "MCP_AUTH_TOKEN" not in os.environ


@pytest.mark.parametrize("token,mode", [("short", ""), ("", ""), ("", "required"), ("", "log"), (TOKEN, "onzin")])
def test_bad_settings_stop_the_server(monkeypatch, token, mode):
    monkeypatch.setenv("MCP_AUTH_TOKEN", token)
    monkeypatch.setenv("MCP_AUTH_MODE", mode)
    with pytest.raises(RuntimeError):
        load_auth_from_env()


def test_only_explicit_off_disables_auth(monkeypatch):
    monkeypatch.delenv("MCP_AUTH_TOKEN", raising=False)
    monkeypatch.setenv("MCP_AUTH_MODE", "off")
    assert load_auth_from_env() is None
