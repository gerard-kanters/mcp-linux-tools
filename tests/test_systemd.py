"""Tests voor het servicebeleid; systemctl wordt nooit echt aangeroepen."""

import subprocess

import pytest

from tests.test_tools import _call, _server
from tools import systemd


@pytest.fixture
def calls(monkeypatch):
    seen = []

    def fake_run(cmd, **_kw):
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "active\n", "")

    monkeypatch.setattr(systemd.subprocess, "run", fake_run)
    return seen


@pytest.mark.parametrize("whitelist,name,allowed", [
    ({"apache2"}, "apache2", True),
    ({"apache2"}, "apache2.service", True),
    ({"apache2.service"}, "apache2", True),
    ({"apache2"}, "nginx", False),
    (set(), "apache2", False),
    ({"*"}, "nginx", True),
    ({"*"}, "mcp-linux-tools", False),
    ({"mcp-linux-tools"}, "mcp-linux-tools.service", False),
])
@pytest.mark.parametrize("tool", ["start_service", "stop_service", "reload_service", "restart_service"])
def test_service_policy(calls, tool, whitelist, name, allowed):
    res = _call(_server(service_whitelist=whitelist), tool, name=name)
    assert res["success"] is allowed
    assert bool(calls) is allowed
    if not allowed:
        assert res["error"]["code"] == "DENIED_SERVICE"


@pytest.mark.parametrize("name", ["", "--all", "mcp-*", "a b", "mcp-linux-tool?", "apache2\n"])
@pytest.mark.parametrize("tool", ["stop_service", "service_status"])
def test_options_and_patterns_are_rejected(calls, tool, name):
    res = _call(_server(service_whitelist={"*"}), tool, name=name)
    assert res["error"]["code"] == "INVALID_INPUT"
    assert calls == []


def test_status_is_allowed_for_every_service(calls):
    assert _call(_server(service_whitelist=set()), "service_status", name="nginx")["success"] is True
