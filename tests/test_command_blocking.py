"""Unit tests voor command blocking (git, mysql)."""


def _is_git_command_blocked(command: str) -> bool:
    """Replica van git_command dangerous check."""
    dangerous_cmds = ["push", "force", "force-push", "delete", "branch -d", "reset --hard"]
    return any(cmd in command.lower() for cmd in dangerous_cmds)


def _is_mysql_query_blocked(query: str) -> bool:
    """Replica van mysql_query dangerous check."""
    query_upper = query.strip().upper()
    dangerous = ["DROP", "TRUNCATE", "DELETE", "ALTER"]
    return any(q in query_upper for q in dangerous)


class TestGitCommandBlocking:
    def test_blocked_commands(self):
        assert _is_git_command_blocked("push origin main") is True
        assert _is_git_command_blocked("reset --hard HEAD") is True
        assert _is_git_command_blocked("branch -d feature") is True
        assert _is_git_command_blocked("push --force") is True

    def test_allowed_commands(self):
        assert _is_git_command_blocked("status") is False
        assert _is_git_command_blocked("log -1") is False
        assert _is_git_command_blocked("diff") is False


class TestMysqlQueryBlocking:
    def test_blocked_queries(self):
        assert _is_mysql_query_blocked("DROP TABLE x") is True
        assert _is_mysql_query_blocked("DELETE FROM users") is True
        assert _is_mysql_query_blocked("ALTER TABLE x ADD col") is True
        assert _is_mysql_query_blocked("TRUNCATE TABLE t") is True

    def test_allowed_queries(self):
        assert _is_mysql_query_blocked("SHOW DATABASES") is False
        assert _is_mysql_query_blocked("SELECT * FROM users") is False
