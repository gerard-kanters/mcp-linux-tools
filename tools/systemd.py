import subprocess

from config import ServerConfig
from core.errors import DENIED_SERVICE, INTERNAL_ERROR, TIMEOUT
from core.response import err, ok


def register_systemd_tools(mcp, cfg: ServerConfig) -> None:
    def _service_aliases(name: str) -> set[str]:
        base = name[:-8] if name.endswith(".service") else name
        return {name, base, f"{base}.service"}

    def _is_blocked_service(name: str) -> bool:
        return bool(_service_aliases(name) & cfg.service_blocked)

    def _deny_if_blocked(name: str, action: str) -> dict | None:
        if _is_blocked_service(name):
            return err(
                DENIED_SERVICE,
                f"Cannot {action} '{name}' (blocked; would disconnect Cursor)",
                hint="Check get_service_whitelist() for blocked services",
                cfg=cfg,
            )
        return None

    def _active_state(name: str) -> str:
        st = subprocess.run(["systemctl", "is-active", name], capture_output=True, text=True, timeout=10)
        if st.returncode == 0:
            return st.stdout.strip()
        return st.stderr.strip() if st.stderr else "unknown"

    def _run_systemctl(action: str, name: str) -> dict:
        denied = _deny_if_blocked(name, action)
        if denied is not None:
            return denied
        try:
            res = subprocess.run(["systemctl", action, name], capture_output=True, text=True, timeout=30)
            if res.returncode != 0:
                error_detail = res.stderr.strip() if res.stderr else "Unknown error"
                return err(INTERNAL_ERROR, f"Failed to {action} {name}: {error_detail}", cfg=cfg)
            verb = {
                "start": "Started",
                "stop": "Stopped",
                "reload": "Reloaded",
                "restart": "Restarted",
            }.get(action, action.capitalize() + "ed")
            return ok(f"{verb} {name}. State: {_active_state(name)}", cfg)
        except subprocess.TimeoutExpired:
            return err(TIMEOUT, f"Timeout during {action} of {name}", cfg=cfg)
        except Exception as e:
            return err(INTERNAL_ERROR, str(e), cfg=cfg)

    @mcp.tool
    def service_status(name: str) -> dict:
        """
        Lees de actieve systemd-status van een service.

        Voert `systemctl is-active` uit. Geen whitelist: elke bestaande unit mag
        worden bevraagd. De MCP-service zelf mag wel status tonen.
        """
        try:
            res = subprocess.run(["systemctl", "is-active", name], capture_output=True, text=True, timeout=10)
            if res.returncode == 0:
                state = res.stdout.strip()
                return ok(f"{name}: {state}", cfg)
            error_msg = res.stderr.strip() if res.stderr else "unknown"
            return ok(f"{name}: {error_msg}", cfg)
        except subprocess.TimeoutExpired:
            return err(TIMEOUT, f"Timeout checking status of {name}", cfg=cfg)
        except Exception as e:
            return err(INTERNAL_ERROR, str(e), cfg=cfg)

    @mcp.tool
    def start_service(name: str) -> dict:
        """
        Start een systemd-service via `systemctl start`.

        Alle services zijn toegestaan behalve de blocked-lijst (o.a. de MCP-server zelf).
        """
        return _run_systemctl("start", name)

    @mcp.tool
    def stop_service(name: str) -> dict:
        """
        Stop een systemd-service via `systemctl stop`.

        Alle services zijn toegestaan behalve de blocked-lijst (o.a. de MCP-server zelf).
        """
        return _run_systemctl("stop", name)

    @mcp.tool
    def reload_service(name: str) -> dict:
        """
        Herlaad een service via `systemctl reload` (voorkeursactie).

        Gebruik bij voorkeur reload in plaats van restart om impact te beperken.
        Alleen als reload niet wordt ondersteund of expliciet nodig is, gebruik `restart_service`.
        """
        return _run_systemctl("reload", name)

    @mcp.tool
    def restart_service(name: str, force_restart: bool = False) -> dict:
        """
        Herlaad standaard een systemd-service of herstart die expliciet.

        Met `force_restart=False` (standaard) voert de tool `systemctl reload` uit;
        alleen `force_restart=True` voert `systemctl restart` uit. Alle services
        zijn toegestaan behalve de blocked-lijst (o.a. de MCP-server zelf).
        """
        if not force_restart:
            return _run_systemctl("reload", name)
        return _run_systemctl("restart", name)
