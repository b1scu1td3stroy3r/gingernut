"""Core data types, shared across capture, engine and report.

Deliberately plain: a captured Request, an Identity to replay it as, and a
Finding when a replay reveals a cross-user access. Nothing here touches the
network.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlsplit

# default auth-bearing headers stripped from a captured request before another
# identity's headers are merged in, so identity A never leaks into B's replay.
AUTH_HEADERS = {
    "cookie", "authorization", "x-api-key", "x-auth-token", "x-csrf-token",
    "x-xsrf-token", "x-access-token", "authentication", "proxy-authorization",
}

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

# severity ladder, low -> high, for sorting and --fail-on
SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


@dataclass
class Request:
    """One captured request to be replayed."""
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes | None = None
    # response the capture recorded for the owner, if any (status, body text)
    owner_status: int | None = None
    owner_body: str | None = None

    @property
    def host(self) -> str:
        return urlsplit(self.url).hostname or ""

    @property
    def path(self) -> str:
        return urlsplit(self.url).path or "/"

    @property
    def is_safe(self) -> bool:
        return self.method.upper() in SAFE_METHODS


@dataclass
class Identity:
    """A user to replay requests as.

    `headers` carries this identity's session (its own Cookie / Authorization).
    `canary` is a string that appears in THIS identity's own authorised
    responses and nobody else's — the owner's canary turning up in another
    identity's response is the confirmed-IDOR signal.
    """
    name: str
    headers: dict[str, str] = field(default_factory=dict)
    canary: str | None = None
    # marks an identity that carries no credentials (tests auth-required).
    anonymous: bool = False


@dataclass
class Response:
    status: int
    body: str
    length: int
    error: str | None = None

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


@dataclass
class Finding:
    severity: str
    kind: str                 # "BOLA", "BFLA", "auth-bypass"
    confirmed: bool           # canary-confirmed vs heuristic
    identity: str             # who we replayed as
    method: str
    url: str
    evidence: str
    owner_status: int
    replay_status: int
    id_locations: list[str] = field(default_factory=list)

    def curl(self, identity_headers: dict[str, str]) -> str:
        parts = [f"curl -i -X {self.method} {_shell_quote(self.url)}"]
        for k, v in identity_headers.items():
            parts.append(f"-H {_shell_quote(f'{k}: {v}')}")
        return " \\\n     ".join(parts)


def _shell_quote(s: str) -> str:
    if all(c.isalnum() or c in "-_./:=&?@%+," for c in s):
        return s
    return "'" + s.replace("'", "'\\''") + "'"
