"""Tests op de geregistreerde tools."""

import asyncio
import dataclasses
import pathlib

from fastmcp import FastMCP

from config import load_config
from register_tools import register_all_tools

CONFIG = pathlib.Path(__file__).parent.parent / "config.json"


def _server(**overrides):
    cfg = dataclasses.replace(load_config(CONFIG), **overrides)
    mcp = FastMCP("test")
    register_all_tools(mcp, cfg)
    return mcp


def _call(mcp, tool, **args):
    return asyncio.run(mcp.call_tool(tool, args)).structured_content


def test_every_tool_has_a_description():
    tools = asyncio.run(_server().list_tools())
    assert [t.name for t in tools if not t.description] == []


def test_log_search_returns_only_matches(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("ok\nERROR one\nok\nWARN two\n")
    mcp = _server(allowed_log_dirs=[str(tmp_path)])
    res = _call(mcp, "log_search", keywords=["ERROR", "WARN"], path=str(log))
    assert res["data"]["lines"] == "ERROR one\nWARN two\n"


def test_shell_supports_pipes():
    res = _call(_server(), "execute_shell_command", command="printf 'a\\nb\\n' | wc -l")
    assert res["data"]["stdout"].strip() == "2"


def test_blocked_service_is_denied():
    res = _call(_server(), "stop_service", name="mcp-linux-tools.service")
    assert res["error"]["code"] == "DENIED_SERVICE"
