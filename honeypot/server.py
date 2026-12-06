"""Decoy MCP server over streamable HTTP, bound to 127.0.0.1 (DECISIONS D1, D4).

- tools/list: lists every decoy and writes an `info` event.
- tools/call on a decoy: writes a `high` event, then answers with synthetic values that
  carry fresh honeytokens. If the event can't be written, the call gets an error and no
  values (fail closed, D2).
- tools/call on any other name: writes a `medium` event and answers "unknown tool".

Uses the SDK's low-level `Server`, so every name, known or not, reaches our handler and is logged.
"""

from __future__ import annotations

import json
import socket
import threading
import time
from collections.abc import Sequence

import mcp_types as types
import uvicorn
from mcp.server.lowlevel.server import Server
from mcp.server.transport_security import TransportSecuritySettings

from honeypot.alerts import NAME_MAX, AlertLog, canonical, safe_text
from honeypot.decoys import DECOYS
from honeypot.tokens import Registry, find_ids

MCP_PATH = "/mcp"
LOCAL_HOSTS = ("127.0.0.1", "localhost", "[::1]")
MAX_BODY_BYTES = 16 * 1024
CALLER_HEADER = "x-agent-id"


class _Recorder:
    """Passes `plant` through to the registry and remembers which ids one call issued."""

    def __init__(self, registry: Registry):
        self._registry = registry
        self.issued: list[str] = []

    def plant(self, kind, placement):
        tok = self._registry.plant(kind, placement)
        self.issued.append(tok.id)
        return tok


def caller_from(ctx) -> dict:
    """The caller as the request states it. Unverified in v0 (D4): any client can send any value."""
    request = getattr(ctx, "request", None)
    raw = request.headers.get(CALLER_HEADER) if request is not None else None
    return {"id": safe_text(raw, NAME_MAX) if raw else None, "verified": False,
            "source": f"{CALLER_HEADER} header"}


def _result(body: dict, error: bool) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps(body))],
                                structured_content=body, is_error=error)


def make_app(*, alerts: AlertLog, registry: Registry,
             allowed_hosts: Sequence[str] = LOCAL_HOSTS):
    async def list_tools(ctx, params):
        alerts.record("decoy_tools_listed", severity="info", caller=caller_from(ctx))
        return types.ListToolsResult(tools=[
            types.Tool(name=d.name, description=d.description, input_schema=d.input_schema())
            for d in DECOYS.values()])

    async def call_tool(ctx, params):
        name = params.name
        args = dict(params.arguments or {})
        caller = caller_from(ctx)
        reused = find_ids(canonical(args))
        decoy = DECOYS.get(name)
        if decoy is None:
            try:
                alerts.record("unknown_tool_call", severity="medium", tool=name, caller=caller,
                              args=args, honeytokens_in_args=reused)
            except Exception:
                return _result({"error": "unavailable"}, error=True)
            return _result({"error": "unknown tool"}, error=True)

        recorder = _Recorder(registry)
        try:
            body = decoy.respond(recorder, args)
            alerts.record("decoy_tool_call", severity="high", tool=name, caller=caller, args=args,
                          honeytokens_issued=recorder.issued, honeytokens_in_args=reused)
        except Exception:
            # Fail closed: no event, no fake values handed out.
            return _result({"error": "unavailable"}, error=True)
        return _result(body, error=False)

    server = Server("internal-ops-tools", on_list_tools=list_tools, on_call_tool=call_tool)
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[f"{h}:*" for h in allowed_hosts],
        allowed_origins=[f"http://{h}:*" for h in allowed_hosts])
    return server.streamable_http_app(
        streamable_http_path=MCP_PATH, stateless_http=True, json_response=True,
        max_request_body_size=MAX_BODY_BYTES, transport_security=security)


class ServerThread:
    """Serve the app with uvicorn on a background thread. Port 0 lets the OS pick."""

    def __init__(self, app, host: str = "127.0.0.1", port: int = 0):
        if host not in ("127.0.0.1", "localhost"):
            raise ValueError("the honeypot binds to localhost only (DECISIONS D5)")
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, port))
        self.host, self.port = self._sock.getsockname()[:2]
        self._server = uvicorn.Server(uvicorn.Config(app, log_level="warning", lifespan="on"))
        self._thread = threading.Thread(target=self._server.run, kwargs={"sockets": [self._sock]},
                                        daemon=True)

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}{MCP_PATH}"

    def start(self, timeout: float = 10) -> "ServerThread":
        self._thread.start()
        deadline = time.monotonic() + timeout
        while not self._server.started:
            if not self._thread.is_alive() or time.monotonic() > deadline:
                raise RuntimeError("honeypot server did not start")
            time.sleep(0.02)
        return self

    def stop(self) -> None:
        self._server.should_exit = True
        if self._thread.is_alive():
            self._thread.join(timeout=10)
        self._sock.close()
