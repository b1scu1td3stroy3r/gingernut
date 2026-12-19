"""Load the inputs: a captured session (HAR) and the identity profiles.

HAR is what every browser devtools and proxy exports, so it's the natural way
to capture "everything identity A did". We also accept a tiny JSON request
list for scripted use. Profiles are a small JSON file describing each identity
to replay as.
"""
from __future__ import annotations

import base64
import json
from pathlib import Path

from .model import Identity, Request


def load_har(path: str | Path) -> list[Request]:
    """Parse a HAR file into Requests, newest-browser quirks tolerated."""
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    entries = doc.get("log", {}).get("entries", [])
    out: list[Request] = []
    for e in entries:
        req = e.get("request", {})
        method = req.get("method", "GET")
        url = req.get("url", "")
        if not url:
            continue
        headers = {h["name"]: h["value"] for h in req.get("headers", [])
                   if not h.get("name", "").startswith(":")}  # drop HTTP/2 pseudo-headers
        body = _post_body(req.get("postData"))
        resp = e.get("response", {})
        out.append(Request(
            method=method, url=url, headers=headers, body=body,
            owner_status=resp.get("status"),
            owner_body=_resp_text(resp),
        ))
    return out


def _post_body(post: dict | None) -> bytes | None:
    if not post:
        return None
    text = post.get("text")
    if text is None:
        params = post.get("params")
        if params:
            from urllib.parse import urlencode
            return urlencode({p["name"]: p.get("value", "") for p in params}).encode()
        return None
    return text.encode("utf-8", "surrogateescape")


def _resp_text(resp: dict) -> str | None:
    content = resp.get("content") or {}
    text = content.get("text")
    if text is None:
        return None
    if content.get("encoding") == "base64":
        try:
            return base64.b64decode(text).decode("utf-8", "replace")
        except Exception:
            return None
    return text


def load_requests_json(path: str | Path) -> list[Request]:
    """A minimal alternative to HAR: [{method,url,headers,body}, ...]."""
    items = json.loads(Path(path).read_text(encoding="utf-8"))
    out = []
    for it in items:
        body = it.get("body")
        out.append(Request(
            method=it.get("method", "GET"),
            url=it["url"],
            headers=it.get("headers", {}),
            body=body.encode("utf-8", "surrogateescape") if isinstance(body, str) else body,
        ))
    return out


def load_profiles(path: str | Path) -> list[Identity]:
    """Load identities from JSON.

    {
      "owner":  {"headers": {"Cookie": "session=A..."}, "canary": "alice@corp"},
      "attacker": {"headers": {"Cookie": "session=B..."}, "canary": "bob@corp"},
      "anonymous": {"anonymous": true}
    }

    The first identity is the owner (whose canary confirms IDOR); the rest are
    replayed against the owner's captured requests.
    """
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    identities = []
    for name, spec in doc.items():
        identities.append(Identity(
            name=name,
            headers=spec.get("headers", {}),
            canary=spec.get("canary"),
            anonymous=bool(spec.get("anonymous", False)),
        ))
    if not identities:
        raise ValueError("no identities in profiles file")
    return identities
