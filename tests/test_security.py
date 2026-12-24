"""Unit tests voor core/security.py allowlist checks."""

import pathlib

import pytest

from core.security import is_allowed_wp_site, is_under_allowlist


class TestIsUnderAllowlist:
    def test_path_under_allowed_base(self):
        allow = ["/var/www", "/opt", "/var/log"]
        assert is_under_allowlist(pathlib.Path("/var/www/site"), allow) is True
        assert is_under_allowlist(pathlib.Path("/var/www/site/sub"), allow) is True
        assert is_under_allowlist(pathlib.Path("/opt/mcp"), allow) is True
        assert is_under_allowlist(pathlib.Path("/var/log/syslog"), allow) is True

    def test_path_exact_match(self):
        allow = ["/var/www", "/opt"]
        assert is_under_allowlist(pathlib.Path("/var/www"), allow) is True
        assert is_under_allowlist(pathlib.Path("/opt"), allow) is True

    def test_path_denied_outside_allowlist(self):
        allow = ["/var/www", "/opt"]
        assert is_under_allowlist(pathlib.Path("/root/.ssh"), allow) is False
        assert is_under_allowlist(pathlib.Path("/etc/passwd"), allow) is False
        assert is_under_allowlist(pathlib.Path("/home/user"), allow) is False

    def test_trailing_slash_base(self):
        allow = ["/opt/"]
        assert is_under_allowlist(pathlib.Path("/opt/mcp"), allow) is True
        assert is_under_allowlist(pathlib.Path("/opt"), allow) is True


class TestIsAllowedWpSite:
    def test_site_allowed(self):
        allowed = ["/var/www/example.com", "/var/www/example.org"]
        assert is_allowed_wp_site("/var/www/example.com", allowed) is True
        assert is_allowed_wp_site("/var/www/example.com/", allowed) is True
        assert is_allowed_wp_site("/var/www/example.com/wp-content", allowed) is True

    def test_site_denied(self):
        allowed = ["/var/www/example.com"]
        assert is_allowed_wp_site("/tmp/random", allowed) is False
        assert is_allowed_wp_site("/var/www/other", allowed) is False
