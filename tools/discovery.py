from config import ServerConfig
from core.response import ok


def register_discovery_tools(mcp, cfg: ServerConfig) -> None:
    @mcp.tool
    def get_server_info() -> dict:
        """
        Geef informatie over deze MCP server instance.

        Geeft server type, IP adres en naam terug om duidelijk te identificeren welke server dit is.
        """
        return ok(
            {
                "server_name": cfg.server_name,
                "server_type": cfg.server_type,
                "server_ip": cfg.server_ip,
                "description": f"Dit is de {cfg.server_type} server (IP: {cfg.server_ip})",
            },
            cfg,
        )

    @mcp.tool
    def get_service_whitelist() -> dict:
        """
        Servicebeleid voor deze server.

        Alle systemd-services mogen via status/start/stop/reload/restart worden
        beheerd, behalve services in `blocked` (config: services.blocked).
        """
        return ok(
            {
                "allow_all": True,
                "blocked": sorted(cfg.service_blocked),
                "actions": ["status", "start", "stop", "reload", "restart"],
            },
            cfg,
        )

    @mcp.tool
    def get_wp_allowed_sites() -> dict:
        """Lijst van WordPress roots waarvoor WP-CLI is toegestaan."""
        return ok(cfg.wp_allowed_sites[:], cfg)
