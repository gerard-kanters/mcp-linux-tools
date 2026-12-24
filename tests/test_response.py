"""Unit tests voor core/response.py en responsemapping."""

from core.response import err, err_denied_path, err_denied_service, ok


def _mock_cfg():
    from config import ServerConfig
    return ServerConfig(
        server_type="development",
        server_ip="192.0.2.10",
        server_name="LinuxTools-Dev",
        log_file="/tmp/mcp.log",
        allowed_log_dirs=["/var/log"],
        allowed_read_dirs=["/var/log", "/etc", "/var/www"],
        allowed_write_dirs=["/var/www", "/opt"],
        service_whitelist={"*"},
        service_blocked={"mcp-linux-tools", "mcp-linux-tools.service"},
        max_bytes=524288,
        max_items=500,
        python_bin="/usr/bin/python3",
        sandbox_cwd="/tmp/sandbox",
        wp_allowed_sites=["/var/www/example.com"],
        wp_bin_candidates=["/usr/bin/wp"],
        wp_log_candidates=["/var/www/example.com/wp-content/debug.log"],
    )


class TestOk:
    def test_ok_structure(self):
        cfg = _mock_cfg()
        r = ok("data", cfg)
        assert r["success"] is True
        assert r["data"] == "data"
        assert r["error"] is None
        assert r["meta"]["server_type"] == "development"
        assert r["meta"]["server_ip"] == "192.0.2.10"

    def test_ok_with_dict_data(self):
        cfg = _mock_cfg()
        r = ok({"key": "value"}, cfg)
        assert r["data"] == {"key": "value"}
        assert r["success"] is True


class TestErr:
    def test_err_structure(self):
        cfg = _mock_cfg()
        r = err("INVALID_INPUT", "test message", cfg=cfg)
        assert r["success"] is False
        assert r["data"] is None
        assert r["error"]["code"] == "INVALID_INPUT"
        assert r["error"]["message"] == "test message"
        assert r["error"]["hint"] is None
        assert r["meta"]["server_type"] == "development"

    def test_err_with_hint(self):
        cfg = _mock_cfg()
        r = err("DENIED_PATH", "denied", hint="Use /var/www", cfg=cfg)
        assert r["error"]["hint"] == "Use /var/www"


class TestErrDeniedPath:
    def test_err_denied_path_structure(self):
        cfg = _mock_cfg()
        r = err_denied_path("/root/secret", ["/var/www", "/opt"], cfg)
        assert r["success"] is False
        assert r["error"]["code"] == "DENIED_PATH"
        assert "not in allowed" in r["error"]["message"]
        assert "/var/www" in r["error"]["hint"]


class TestErrDeniedService:
    def test_err_denied_service_structure(self):
        cfg = _mock_cfg()
        r = err_denied_service("unknown-service", cfg)
        assert r["success"] is False
        assert r["error"]["code"] == "DENIED_SERVICE"
        assert "unknown-service" in r["error"]["message"]
        assert "blocked" in r["error"]["message"]
