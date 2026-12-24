import re
import subprocess

from config import ServerConfig
from core.errors import INTERNAL_ERROR, INVALID_INPUT, TIMEOUT
from core.response import err, err_denied_service, ok

SERVICE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9@._:\\-]*\Z")


def register_systemd_tools(mcp, cfg: ServerConfig) -> None:
    def _service_aliases(name: str) -> set[str]:
        base = name[:-8] if name.endswith(".service") else name
        return {name, base, f"{base}.service"}

    def _deny_if_not_allowed(name: str) -> dict | None:
        # Weigert ook opties (--all) en patronen (mcp-*), die systemctl zou uitvoeren.
        if not SERVICE_NAME.match(name):
            return err(INVALID_INPUT, "Invalid service name", cfg=cfg)
        aliases = _service_aliases(name)
        if aliases & cfg.service_blocked:
            return err_denied_service(name, cfg, "is blocked")
        if "*" not in cfg.service_whitelist and not aliases & cfg.service_whitelist:
            return err_denied_service(name, cfg, "is not in services.whitelist")
        return None

    def _active_state(name: str) -> str:
        st = subprocess.run(["systemctl", "is-active", name], capture_output=True, text=True, timeout=10)
        if st.returncode == 0:
            return st.stdout.strip()
        return st.stderr.strip() if st.stderr else "unknown"

    def _run_systemctl(action: str, name: str) -> dict:
        denied = _deny_if_not_allowed(name)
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

        Alleen-lezen en toegestaan voor elke service.
        """
        if not SERVICE_NAME.match(name):
            return err(INVALID_INPUT, "Invalid service name", cfg=cfg)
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

        Zie `get_service_whitelist` voor toegestane services.
        """
        return _run_systemctl("start", name)

    @mcp.tool
    def stop_service(name: str) -> dict:
        """
        Stop een systemd-service via `systemctl stop`.

        Zie `get_service_whitelist` voor toegestane services.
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
        alleen `force_restart=True` voert `systemctl restart` uit.
        """
        if not force_restart:
            return _run_systemctl("reload", name)
        return _run_systemctl("restart", name)
