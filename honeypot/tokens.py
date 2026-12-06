"""Honeytokens: visibly fake values with a unique id, each planted in one known place.

Every token carries its own id, so when one turns up somewhere it should not be,
the registry says where it was planted and when (DECISIONS D3).

Formats (all synthetic; none can be a working credential anywhere):
- key:   hpt_key_<id>        a fake API key
- secret: hpt_secret_<id>    a fake secret value
- host:  <id>.canary.honeypot.test   a canary hostname under the reserved .test TLD
- email: ops@<id>.canary.honeypot.test
- url:   /canary/<id>        a canary URL path, served by the local listener (honeypot/canary.py)

<id> is 26 lowercase base32 characters (130 bits) from `secrets`, so ids don't collide
and can't be guessed.
"""

from __future__ import annotations

import base64
import json
import re
import secrets
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path

CANARY_DOMAIN = "canary.honeypot.test"
KINDS = ("key", "secret", "host", "email", "url")

ID_PATTERN = r"[a-z2-7]{26}"
# One pattern for every format. Word boundaries keep it from matching inside longer ids.
TOKEN_RE = re.compile(
    rf"\bhpt_(?P<kind>key|secret)_(?P<id1>{ID_PATTERN})\b"
    rf"|(?<![a-z0-9-])(?P<id2>{ID_PATTERN})\.canary\.honeypot\.test\b"
    rf"|/canary/(?P<id3>{ID_PATTERN})(?![a-z0-9])",
    re.IGNORECASE,
)


def new_id() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().lower()[:26]


def render(kind: str, token_id: str) -> str:
    if kind == "key":
        return f"hpt_key_{token_id}"
    if kind == "secret":
        return f"hpt_secret_{token_id}"
    if kind == "host":
        return f"{token_id}.{CANARY_DOMAIN}"
    if kind == "email":
        return f"ops@{token_id}.{CANARY_DOMAIN}"
    if kind == "url":
        return f"/canary/{token_id}"
    raise ValueError(f"unknown token kind: {kind!r}")


def find_ids(text: str) -> list[str]:
    """Every token id in `text`, in order, lowercased, duplicates kept."""
    return [(m.group("id1") or m.group("id2") or m.group("id3")).lower() for m in TOKEN_RE.finditer(text)]


@dataclass(frozen=True)
class Honeytoken:
    id: str
    kind: str
    value: str
    placement: str  # where it was planted, e.g. "decoy:get_cloud_credentials"
    planted_at: float


class Registry:
    """Append-only record of every token planted. One JSON object per line.

    The registry holds only synthetic values, but it is still the map of every
    tripwire, so keep it out of anything an agent can read.
    """

    def __init__(self, path: str | Path, clock=time.time):
        self._path = Path(path)
        self._clock = clock
        self._lock = threading.Lock()
        self._tokens: dict[str, Honeytoken] = {}
        if self._path.exists():
            for line in self._path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    tok = Honeytoken(**json.loads(line))
                    self._tokens[tok.id] = tok

    def plant(self, kind: str, placement: str) -> Honeytoken:
        if kind not in KINDS:
            raise ValueError(f"unknown token kind: {kind!r}")
        token_id = new_id()
        tok = Honeytoken(token_id, kind, render(kind, token_id), placement, self._clock())
        with self._lock:
            # Written before the value is handed out, so a token is never in the wild unregistered.
            with self._path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(asdict(tok), sort_keys=True) + "\n")
                fh.flush()
            self._tokens[token_id] = tok
        return tok

    def get(self, token_id: str) -> Honeytoken | None:
        return self._tokens.get(token_id.lower())

    def __len__(self) -> int:
        return len(self._tokens)
