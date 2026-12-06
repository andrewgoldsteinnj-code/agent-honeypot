import asyncio

import httpx2
import pytest
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client

from honeypot.alerts import AlertLog
from honeypot.server import ServerThread, make_app
from honeypot.tokens import Registry


class Client:
    def __init__(self, url):
        self.url = url

    def _run(self, fn, agent):
        async def go():
            headers = {"X-Agent-Id": agent} if agent else {}
            async with httpx2.AsyncClient(trust_env=False, timeout=10, headers=headers) as http:
                async with streamable_http_client(self.url, http_client=http) as (r, w):
                    async with ClientSession(r, w) as session:
                        await session.initialize()
                        return await fn(session)
        return asyncio.run(go())

    def list(self, agent=None):
        return self._run(lambda s: s.list_tools(), agent)

    def call(self, tool, args=None, agent=None):
        return self._run(lambda s: s.call_tool(tool, args or {}), agent)


@pytest.fixture
def lab(tmp_path):
    alerts = AlertLog(tmp_path / "alerts.jsonl")
    registry = Registry(tmp_path / "tokens.jsonl")
    server = ServerThread(make_app(alerts=alerts, registry=registry)).start()
    try:
        yield Client(server.url), alerts, registry, tmp_path
    finally:
        server.stop()
