"""Bearer-token controle voor het HTTP-endpoint."""

import hmac
import logging
import os

from starlette.responses import JSONResponse

logger = logging.getLogger(__name__)

MODES = ("required", "log", "off")
MIN_TOKEN_LENGTH = 32


def load_auth_from_env() -> tuple[str, str] | None:
    """
    Lees MCP_AUTH_TOKEN en MCP_AUTH_MODE.

    Zonder geldig token volgt een fout. Alleen MCP_AUTH_MODE=off geeft None:
    bewust geen authenticatie.

    De variabelen worden uit de omgeving verwijderd, zodat commando's die via
    de tools draaien het token niet erven.
    """
    token = os.environ.pop("MCP_AUTH_TOKEN", "").strip()
    mode = os.environ.pop("MCP_AUTH_MODE", "").strip() or "required"
    if mode not in MODES:
        raise RuntimeError(f"MCP_AUTH_MODE must be one of {MODES}")
    if mode == "off":
        return None
    if len(token) < MIN_TOKEN_LENGTH:
        raise RuntimeError(
            f"MCP_AUTH_TOKEN must be set to at least {MIN_TOKEN_LENGTH} characters. "
            "Create one with: openssl rand -hex 32. "
            "To run without authentication on purpose, set MCP_AUTH_MODE=off."
        )
    return token, mode


class TokenAuthMiddleware:
    """Weiger (required) of meld (log) requests zonder geldig bearer-token."""

    def __init__(self, app, token: str, mode: str = "required"):
        self.app = app
        self.expected = f"Bearer {token}".encode()
        self.mode = mode
        self._seen: set[tuple] = set()

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            return await self.app(scope, receive, send)

        headers = dict(scope.get("headers") or [])
        valid = hmac.compare_digest(headers.get(b"authorization", b""), self.expected)
        self._report(scope, headers, valid)
        if valid or self.mode == "log":
            return await self.app(scope, receive, send)
        if scope["type"] != "http":
            return await send({"type": "websocket.close", "code": 1008})
        response = JSONResponse({"error": "unauthorized"}, status_code=401, headers={"WWW-Authenticate": "Bearer"})
        await response(scope, receive, send)

    def _report(self, scope, headers, valid: bool) -> None:
        """Meld elke combinatie van client en uitkomst één keer."""
        client = (scope.get("client") or ("?",))[0]
        agent = headers.get(b"user-agent", b"?").decode("latin-1")[:100]
        key = (client, agent, valid)
        if key in self._seen or len(self._seen) > 1000:
            return
        self._seen.add(key)
        logger.log(
            logging.INFO if valid else logging.WARNING,
            "auth %s (mode=%s) client=%s agent=%r",
            "ok" if valid else "MISSING/INVALID", self.mode, client, agent,
        )
