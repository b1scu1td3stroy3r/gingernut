"""Object-identifier detection.

BOLA is about object references, so gingernut points out where a request
carries one: numeric path segments, UUIDs, long hex/base64-ish tokens, and
common id-bearing parameters. This labels a finding as object-level and tells
you which value to try swapping — it does not itself mutate anything.
"""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit

_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                   r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_NUMERIC = re.compile(r"^\d{1,19}$")
_LONGHEX = re.compile(r"^[0-9a-fA-F]{16,}$")
_OBJECTISH = re.compile(r"^[A-Za-z0-9_-]{12,}$")
_ID_PARAMS = re.compile(r"(^|_)(id|uid|uuid|guid|key|ref|account|user|order|"
                        r"invoice|doc|file|object|record|customer)s?$", re.I)


def _looks_like_id(value: str) -> str | None:
    if _UUID.match(value):
        return "uuid"
    if _NUMERIC.match(value):
        return "numeric"
    if _LONGHEX.match(value):
        return "hex-token"
    if _OBJECTISH.match(value) and any(c.isdigit() for c in value):
        return "opaque-token"
    return None


def object_ids(url: str, body: bytes | None = None) -> list[str]:
    """Human-readable locations of likely object references in a request."""
    found: list[str] = []
    parts = urlsplit(url)

    for seg in parts.path.split("/"):
        if not seg:
            continue
        kind = _looks_like_id(seg)
        if kind:
            found.append(f"path segment '{seg}' ({kind})")

    for name, value in parse_qsl(parts.query):
        if _ID_PARAMS.search(name) or _looks_like_id(value):
            found.append(f"query '{name}={value}'")

    if body:
        try:
            text = body.decode("utf-8", "replace")
        except Exception:
            text = ""
        for name, value in parse_qsl(text):
            if _ID_PARAMS.search(name):
                found.append(f"body field '{name}={value}'")
        # shallow JSON id fields, without parsing arbitrary depth
        for m in re.finditer(r'"(\w*(?:id|key|ref|account|user)\w*)"\s*:\s*"?([\w-]+)"?',
                             text, re.I):
            found.append(f"json '{m.group(1)}={m.group(2)}'")

    return list(dict.fromkeys(found))
