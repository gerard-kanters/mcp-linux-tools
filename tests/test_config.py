"""Tests voor config.json en de optionele host/poort."""

import json
import pathlib

from config import load_config

SAMPLE = pathlib.Path(__file__).parent.parent / "config.json"


def test_sample_config_loads():
    cfg = load_config(SAMPLE)
    assert "mcp-linux-tools" in cfg.service_blocked
    assert "*" not in cfg.service_whitelist
    assert cfg.server_port == 8765


def test_host_and_port_are_optional(tmp_path):
    raw = json.loads(SAMPLE.read_text())
    del raw["server"]
    path = tmp_path / "c.json"
    path.write_text(json.dumps(raw))
    cfg = load_config(path)
    assert (cfg.server_host, cfg.server_port) == ("0.0.0.0", 8765)


def test_missing_service_lists_are_safe(tmp_path):
    raw = json.loads(SAMPLE.read_text())
    del raw["services"]
    path = tmp_path / "c.json"
    path.write_text(json.dumps(raw))
    cfg = load_config(path)
    assert cfg.service_whitelist == set()
    assert cfg.service_blocked == {"mcp-linux-tools"}
