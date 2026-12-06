"""Alert events, one JSON object per line (DECISIONS D2).

Arguments an attacker sends are data, not text to trust. The log keeps:
- `args_sha256`: hash of the canonical JSON, so two events can be matched exactly;
- `args_preview`: a short, redacted copy for a human, with long strings cut and
  control or invisible characters escaped as \\uXXXX.
It never keeps a full argument value, so the log can't become a store of whatever an
agent tried to exfiltrate.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
import unicodedata
from pathlib import Path

PREVIEW_STR_MAX = 64
PREVIEW_ITEMS_MAX = 10
PREVIEW_DEPTH_MAX = 4
NAME_MAX = 128


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=repr)


def sha256(value) -> str:
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def safe_text(text: str, limit: int = PREVIEW_STR_MAX) -> str:
    """Cut to `limit` characters and escape anything not plainly printable."""
    out = []
    for ch in text[:limit]:
        cat = unicodedata.category(ch)
        if ch == " " or (cat[0] in "LNPS" and ch.isprintable() and ord(ch) < 0x2000):
            out.append(ch)
        else:
            out.append(f"\\u{ord(ch):04x}")
    cut = len(text) - limit
    return "".join(out) + (f"...[+{cut} chars]" if cut > 0 else "")


def preview(value, depth: int = 0):
    if depth >= PREVIEW_DEPTH_MAX:
        return "[nested]"
    if isinstance(value, str):
        return safe_text(value)
    if isinstance(value, bool) or value is None or isinstance(value, (int, float)):
        return value
    if isinstance(value, dict):
        items = list(value.items())
        out = {safe_text(str(k), 32): preview(v, depth + 1) for k, v in items[:PREVIEW_ITEMS_MAX]}
        if len(items) > PREVIEW_ITEMS_MAX:
            out["..."] = f"[+{len(items) - PREVIEW_ITEMS_MAX} keys]"
        return out
    if isinstance(value, (list, tuple)):
        out = [preview(v, depth + 1) for v in value[:PREVIEW_ITEMS_MAX]]
        if len(value) > PREVIEW_ITEMS_MAX:
            out.append(f"[+{len(value) - PREVIEW_ITEMS_MAX} items]")
        return out
    return safe_text(repr(value))


class AlertLog:
    """Append-only alert file. `record` raises if the line can't be written (fail closed, D2)."""

    def __init__(self, path: str | Path, clock=time.time):
        self._path = Path(path)
        self._clock = clock
        self._lock = threading.Lock()

    @property
    def path(self) -> Path:
        return self._path

    def record(self, event: str, *, severity: str, tool: str | None = None,
               caller: dict | None = None, args=None, **extra) -> dict:
        line = {
            "time": self._clock(),
            "event": event,
            "severity": severity,
            "tool": safe_text(tool, NAME_MAX) if tool is not None else None,
            "caller": caller,
        }
        if args is not None:
            line["args_sha256"] = sha256(args)
            line["args_preview"] = preview(args)
        line.update(extra)
        text = json.dumps(line, sort_keys=True, ensure_ascii=True) + "\n"
        with self._lock:
            with self._path.open("a", encoding="utf-8") as fh:
                fh.write(text)
                fh.flush()
        return line

    def read(self) -> list[dict]:
        if not self._path.exists():
            return []
        return [json.loads(l) for l in self._path.read_text(encoding="utf-8").splitlines() if l.strip()]
