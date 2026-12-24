"""Tests voor de cron-tools; de echte crontab wordt nooit gelezen of geschreven."""

import subprocess
from datetime import datetime

import pytest

from tests.test_tools import _call, _server
from tools import cron_tools

OUTSIDE = "MAILTO=x\n5 5 * * * /bin/handmatig\n"


@pytest.fixture
def tab(monkeypatch):
    state = {"text": OUTSIDE}

    def write(_user, content):
        state["text"] = content
        return "ok"

    monkeypatch.setattr(cron_tools, "_get_crontab", lambda _user: state["text"])
    monkeypatch.setattr(cron_tools, "_set_crontab", write)
    return state


def _add(job, command):
    return _call(_server(), "cron_add", job_id=job, schedule="0 3 * * *", command=command)


def _enable(job, enabled):
    return _call(_server(), "cron_enable", job_id=job, enabled=enabled)


def test_jobs_do_not_affect_each_other(tab):
    _add("a", "/bin/a")
    _add("b", "/bin/b")
    text = tab["text"]
    assert text.startswith(OUTSIDE)
    for job in ("a", "b"):
        assert text.count(f"# MCP: id={job} enabled=1\n0 3 * * * /bin/{job}\n") == 1
        assert text.count(f"/bin/{job}\n") == 1

    _call(_server(), "cron_remove", job_id="a")
    assert "/bin/a\n" not in tab["text"] and "id=a " not in tab["text"]
    assert "# MCP: id=b enabled=1\n0 3 * * * /bin/b\n" in tab["text"]


def test_add_replaces_same_id_and_removing_unknown_changes_nothing(tab):
    _add("a", "/bin/oud")
    _add("a", "/bin/nieuw")
    assert "/bin/oud" not in tab["text"] and tab["text"].count("/bin/nieuw") == 1
    before = tab["text"]
    _call(_server(), "cron_remove", job_id="onbekend")
    assert tab["text"] == before


def test_disable_and_enable_restores_the_job(tab):
    _add("job", "/bin/a")
    _add("job2", "/bin/b")
    before = tab["text"]
    _enable("job", False)
    assert "# MCP: id=job enabled=0\n# 0 3 * * * /bin/a\n" in tab["text"]
    assert "\n0 3 * * * /bin/b\n" in tab["text"]
    _enable("job", False)
    _enable("job", True)
    assert tab["text"] == before


def test_enable_unknown_job_is_an_error(tab):
    assert _enable("onbekend", True)["error"]["code"] == "NOT_FOUND"
    assert tab["text"] == OUTSIDE


def test_unreadable_crontab_is_never_overwritten(monkeypatch):
    calls = []

    def fake_run(cmd, **_kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 1, "", "permission denied")

    monkeypatch.setattr(cron_tools, "run", fake_run)
    assert _add("a", "/bin/a")["success"] is False
    assert all(cmd[-1] == "-l" for cmd in calls)


def test_next_runs_are_in_local_time():
    runs = _call(_server(), "cron_next_runs", schedule="30 3 * * *", n=3)["data"]
    assert [r[11:] for r in runs] == ["03:30:00"] * 3
    assert datetime.fromisoformat(runs[0]) > datetime.now()
