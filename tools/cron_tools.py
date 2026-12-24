import os
import re
import tempfile
import time
from datetime import datetime
from typing import Optional

from config import ServerConfig
from core.errors import COMMAND_BLOCKED, INVALID_INPUT, INTERNAL_ERROR, NOT_FOUND
from core.process import run
from core.response import err, ok

try:
    from croniter import croniter  # type: ignore[import]
except Exception:
    croniter = None


CRON_USER = "root"
MCP_SECTION_BEGIN = "# --- BEGIN MCP MANAGED ---"
MCP_SECTION_END = "# --- END MCP MANAGED ---"
CRON_MAX_LINES = 2000


# Een job is een markerregel met daaronder de cronregel ("# " ervoor = uitgeschakeld).
_MARKER = re.compile(r"^# MCP: id=([A-Za-z0-9._\-]+)(?:\s|$)")


def _validate_schedule(s: str) -> bool:
    valid = bool(re.match(r"^\S+\s+\S+\s+\S+\s+\S+\s+\S+$", s.strip()))
    if valid and croniter:
        try:
            croniter(s, time.time())
        except Exception:
            return False
    return valid


def _get_crontab(user: str) -> str:
    p = run(["crontab", "-u", user, "-l"])
    if p.returncode != 0:
        if "no crontab for" in (p.stderr or "").lower():
            return ""
        # Nooit als leeg behandelen: een volgende schrijfactie zou alles wissen.
        raise RuntimeError(f"Cannot read crontab: {(p.stderr or '').strip()}")
    return p.stdout or ""


def _set_crontab(user: str, content: str) -> str:
    if content.count("\n") > CRON_MAX_LINES:
        return "crontab too large"
    with tempfile.NamedTemporaryFile("w", delete=False) as tf:
        tf.write(content)
        tpath = tf.name
    pr = run(["crontab", "-u", user, tpath])
    try:
        os.unlink(tpath)
    except Exception:
        pass
    return pr.stderr.strip() if pr.returncode != 0 else "ok"


def _ensure_section(text: str) -> str:
    if MCP_SECTION_BEGIN in text and MCP_SECTION_END in text:
        return text
    if text and not text.endswith("\n"):
        text += "\n"
    return text + f"{MCP_SECTION_BEGIN}\n{MCP_SECTION_END}\n"


def _find_job(lines: list[str], job_id: str) -> tuple[int, int] | None:
    """Geef (begin, eind) van een job; de cronregel ontbreekt als eind == begin + 1."""
    for i, line in enumerate(lines):
        m = _MARKER.match(line)
        if m and m.group(1) == job_id:
            has_command = i + 1 < len(lines) and lines[i + 1].strip() and not _MARKER.match(lines[i + 1])
            return i, i + 2 if has_command else i + 1
    return None


def _join(lines: list[str]) -> str:
    return "\n".join(lines) + ("\n" if lines else "")


def _replace_or_append_job(section: str, job_id: str, line: Optional[str]) -> str:
    lines = section.splitlines()
    new = [f"# MCP: id={job_id} enabled=1", line] if line else []
    start, end = _find_job(lines, job_id) or (len(lines), len(lines))
    lines[start:end] = new
    return _join(lines)


def _set_enabled(section: str, job_id: str, enabled: bool) -> str | None:
    """Zet een job aan of uit; None als de job niet bestaat."""
    lines = section.splitlines()
    found = _find_job(lines, job_id)
    if not found or found[1] - found[0] < 2:
        return None
    start = found[0]
    command = lines[start + 1].removeprefix("# ")
    lines[start] = f"# MCP: id={job_id} enabled={'1' if enabled else '0'}"
    lines[start + 1] = command if enabled else "# " + command
    return _join(lines)


def register_cron_tools(mcp, cfg: ServerConfig) -> None:
    @mcp.tool
    def cron_list() -> dict:
        """
        Lees de volledige crontab van root (alleen-lezen).
        """
        try:
            content = _get_crontab(CRON_USER)
            return ok(content, cfg)
        except Exception as e:
            return err(INTERNAL_ERROR, str(e), cfg=cfg)

    @mcp.tool
    def cron_add(job_id: str, schedule: str, command: str) -> dict:
        """
        Voeg een root-cronjob toe, of vervang die met hetzelfde `job_id`.

        `schedule` heeft vijf cronvelden; `command` begint met een absoluut pad. Regels buiten de MCP-sectie blijven behouden.
        """
        if not job_id or not job_id.strip():
            return err(INVALID_INPUT, "job_id cannot be empty", cfg=cfg)
        if not schedule or not schedule.strip():
            return err(INVALID_INPUT, "schedule cannot be empty", cfg=cfg)
        if not command or not command.strip():
            return err(INVALID_INPUT, "command cannot be empty", cfg=cfg)
        if not _validate_schedule(schedule):
            return err(INVALID_INPUT, "invalid schedule format", hint="Use format: minute hour day month weekday", cfg=cfg)
        if not re.match(r"^[A-Za-z0-9._\-]+$", job_id):
            return err(INVALID_INPUT, "job_id must be alphanumeric with ._- only", cfg=cfg)
        first = command.split()[0]
        if not os.path.isabs(first):
            return err(COMMAND_BLOCKED, "command must be absolute path", hint="Use e.g. /usr/bin/echo", cfg=cfg)

        try:
            content = _ensure_section(_get_crontab(CRON_USER))
            pre, mid, post = content.partition(MCP_SECTION_BEGIN)
            sect, mid2, post2 = post.partition(MCP_SECTION_END)
            section_body = _replace_or_append_job(sect, job_id, f"{schedule} {command}")
            new_content = pre + mid + section_body + mid2 + post2
            res = _set_crontab(CRON_USER, new_content)
            if res == "ok":
                return ok("ok", cfg)
            return err(INTERNAL_ERROR, res, cfg=cfg)
        except Exception as e:
            return err(INTERNAL_ERROR, str(e), cfg=cfg)

    @mcp.tool
    def cron_remove(job_id: str) -> dict:
        """
        Verwijder een met `cron_add` gemaakte job uit de root-crontab.
        """
        if not job_id or not job_id.strip():
            return err(INVALID_INPUT, "job_id cannot be empty", cfg=cfg)
        try:
            content = _ensure_section(_get_crontab(CRON_USER))
            pre, mid, post = content.partition(MCP_SECTION_BEGIN)
            sect, mid2, post2 = post.partition(MCP_SECTION_END)
            section_body = _replace_or_append_job(sect, job_id, None)
            new_content = pre + mid + section_body + mid2 + post2
            res = _set_crontab(CRON_USER, new_content)
            if res == "ok":
                return ok("ok", cfg)
            return err(INTERNAL_ERROR, res, cfg=cfg)
        except Exception as e:
            return err(INTERNAL_ERROR, str(e), cfg=cfg)

    @mcp.tool
    def cron_enable(job_id: str, enabled: bool) -> dict:
        """
        Schakel een met `cron_add` gemaakte root-cronjob in of uit.
        """
        if not job_id or not job_id.strip():
            return err(INVALID_INPUT, "job_id cannot be empty", cfg=cfg)
        try:
            content = _ensure_section(_get_crontab(CRON_USER))
            pre, mid, post = content.partition(MCP_SECTION_BEGIN)
            sect, mid2, post2 = post.partition(MCP_SECTION_END)
            section_body = _set_enabled(sect, job_id, enabled)
            if section_body is None:
                return err(NOT_FOUND, f"No MCP-managed cron job with id '{job_id}'", cfg=cfg)
            new_content = pre + mid + section_body + mid2 + post2
            res = _set_crontab(CRON_USER, new_content)
            if res == "ok":
                return ok("ok", cfg)
            return err(INTERNAL_ERROR, res, cfg=cfg)
        except Exception as e:
            return err(INTERNAL_ERROR, str(e), cfg=cfg)

    @mcp.tool
    def cron_next_runs(schedule: str, n: int = 5) -> dict:
        """
        Bereken de volgende `n` (1-20) uitvoertijden van een cronschema in lokale tijd.
        """
        if not schedule or not schedule.strip():
            return err(INVALID_INPUT, "schedule cannot be empty", cfg=cfg)
        if not _validate_schedule(schedule):
            return err(INVALID_INPUT, "invalid schedule format", cfg=cfg)
        if not croniter:
            return err(INTERNAL_ERROR, "croniter not installed", cfg=cfg)
        try:
            safe_n = max(1, min(20, int(n)))
            it = croniter(schedule, datetime.now())
            times = [it.get_next(datetime).strftime("%Y-%m-%d %H:%M:%S") for _ in range(safe_n)]
            return ok(times, cfg)
        except Exception as e:
            return err(INTERNAL_ERROR, str(e), cfg=cfg)
