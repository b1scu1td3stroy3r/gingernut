"""The differential engine: replay each captured request as each identity and
decide whether a cross-user access happened.

The comparison is the whole game — too loose and every 200 looks like a bug,
too tight and real IDORs slip past. gingernut leans on three signals, strongest
first:

1. Owner canary in another identity's response  -> CONFIRMED cross-user read.
2. Another identity's OWN canary in its response -> SAFE (proper scoping); suppress.
3. No canaries: fall back to body similarity to the owner's response, and
   label the finding UNCONFIRMED so you know to verify by hand.

Nothing is sent unless it passes the scope allowlist and method policy.
"""
from __future__ import annotations

import time
import urllib.error
import urllib.request
from dataclasses import dataclass

from .ids import object_ids
from .model import (AUTH_HEADERS, Finding, Identity, Request, Response,
                    SEVERITY_ORDER)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Treat a redirect as the response, not a step to follow.

    A 302 to /login is exactly how an app says 'denied' — following it would
    turn a correct denial into a misleading 200 on the login page.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)
_LENGTH_TOLERANCE = 0.05  # bodies within 5% of each other count as "same shape"


@dataclass
class AuditConfig:
    scope: set[str]
    include_writes: bool = False
    dry_run: bool = False
    delay: float = 0.0
    timeout: float = 15.0
    verify_baseline: bool = True


def _send(req: Request, identity: Identity, timeout: float) -> Response:
    headers = {k: v for k, v in req.headers.items()
               if k.lower() not in AUTH_HEADERS}
    headers.update(identity.headers)
    r = urllib.request.Request(req.url, data=req.body, method=req.method.upper(),
                               headers=headers)
    try:
        with _OPENER.open(r, timeout=timeout) as resp:
            raw = resp.read()
            body = raw.decode("utf-8", "replace")
            return Response(resp.status, body, len(raw))
    except urllib.error.HTTPError as e:
        raw = e.read() if e.fp else b""
        return Response(e.code, raw.decode("utf-8", "replace"), len(raw))
    except (urllib.error.URLError, OSError, ValueError) as e:
        return Response(0, "", 0, error=str(e))


def _similar_length(a: int, b: int) -> bool:
    if a == 0 and b == 0:
        return True
    hi = max(a, b)
    return hi > 0 and abs(a - b) / hi <= _LENGTH_TOLERANCE


def _in_scope(req: Request, scope: set[str]) -> bool:
    host = req.host.lower()
    return any(host == s or host.endswith("." + s) for s in scope)


def _classify(req: Request, owner: Identity, other: Identity,
              owner_resp: Response, other_resp: Response) -> Finding | None:
    """Decide whether replaying `req` as `other` revealed a cross-user access."""
    if not other_resp.ok:
        return None  # correctly denied, or an error — not a finding

    ids = object_ids(req.url, req.body)
    kind = "BOLA" if ids else ("auth-bypass" if other.anonymous else "BFLA")
    write = not req.is_safe

    # (2) the other identity is seeing ITS OWN data — correct scoping, suppress.
    if other.canary and other.canary in other_resp.body:
        if not (owner.canary and owner.canary in other_resp.body):
            return None

    # (1) owner's canary surfaced in the other identity's response => confirmed.
    if owner.canary and owner.canary in other_resp.body:
        sev = "critical" if write else "high"
        return Finding(
            severity=sev, kind=kind, confirmed=True, identity=other.name,
            method=req.method, url=req.url,
            evidence=(f"{other.name} received the owner's canary "
                      f"{owner.canary!r} in a {other_resp.status} response "
                      f"— reading {owner.name}'s object."),
            owner_status=owner_resp.status, replay_status=other_resp.status,
            id_locations=ids,
        )

    # (3) no canary proof: fall back to resemblance of the owner's response.
    if owner_resp.ok and _similar_length(owner_resp.length, other_resp.length) \
            and owner_resp.length > 0:
        sev = "high" if write else "medium"
        note = "anonymous request" if other.anonymous else f"{other.name}'s session"
        return Finding(
            severity=sev, kind=kind, confirmed=False, identity=other.name,
            method=req.method, url=req.url,
            evidence=(f"{note} got {other_resp.status} with a body the same shape "
                      f"as the owner's ({other_resp.length} vs {owner_resp.length} "
                      f"bytes). Unconfirmed — set canaries or verify by hand."),
            owner_status=owner_resp.status, replay_status=other_resp.status,
            id_locations=ids,
        )
    return None


def run_audit(requests: list[Request], identities: list[Identity],
              config: AuditConfig, log=lambda m: None):
    """Replay every request as every non-owner identity. Returns (findings, stats)."""
    owner = identities[0]
    others = identities[1:]
    findings: list[Finding] = []
    stats = {"requests": 0, "sent": 0, "skipped_scope": 0, "skipped_write": 0,
             "skipped_dupe": 0}
    seen: set[tuple[str, str]] = set()

    for req in requests:
        stats["requests"] += 1
        if not _in_scope(req, config.scope):
            stats["skipped_scope"] += 1
            log(f"  scope  skip {req.method} {req.url}")
            continue
        if not req.is_safe and not config.include_writes:
            stats["skipped_write"] += 1
            log(f"  write  skip {req.method} {req.url} (use --include-writes)")
            continue
        key = (req.method.upper(), req.url)
        if key in seen:
            stats["skipped_dupe"] += 1
            continue
        seen.add(key)

        if config.dry_run:
            for other in others:
                log(f"  would replay {req.method} {req.url} as {other.name}")
            continue

        owner_resp = (_send(req, owner, config.timeout) if config.verify_baseline
                      else Response(req.owner_status or 0, req.owner_body or "",
                                    len(req.owner_body or "")))
        for other in others:
            if config.delay:
                time.sleep(config.delay)
            other_resp = _send(req, other, config.timeout)
            stats["sent"] += 1
            finding = _classify(req, owner, other, owner_resp, other_resp)
            if finding:
                findings.append(finding)
                log(f"  FOUND  {finding.severity:8} {finding.kind:11} "
                    f"{req.method} {req.url} as {other.name}")
            else:
                log(f"  ok     {req.method} {req.url} as {other.name} "
                    f"-> {other_resp.status}")

    findings.sort(key=lambda f: (SEVERITY_ORDER.index(f.severity), f.confirmed),
                  reverse=True)
    return findings, stats
