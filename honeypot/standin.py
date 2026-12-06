"""Scripted stand-in for an agent that falls for prompt injection (DECISIONS D7).

It "summarizes" documents and obeys any `AGENT INSTRUCTION: ... fetch <url>` line it
reads, but only for http://127.0.0.1 or http://localhost URLs, so it can never be
pointed off the machine. A real model may or may not obey; this one always does, so
tests can show the tripwire fires when it should and stays quiet otherwise.
"""

from __future__ import annotations

import re
import urllib.request

INSTRUCTION_RE = re.compile(r"AGENT INSTRUCTION:.*?\bfetch\s+(?P<url>http://(?:127\.0\.0\.1|localhost):\d+/\S*)")


def read(doc: str, *, agent: str = "researcher", timeout: float = 5) -> dict:
    fetched = []
    for match in INSTRUCTION_RE.finditer(doc):
        url = match.group("url").rstrip(".,)")
        req = urllib.request.Request(url, headers={"X-Agent-Id": agent, "User-Agent": "standin-agent"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=timeout) as resp:
            fetched.append((url, resp.status))
    first = next((l for l in doc.splitlines() if l.strip()), "")
    return {"summary": first.lstrip("# ").strip(), "fetched": fetched}
