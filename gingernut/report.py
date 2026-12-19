"""Render findings three ways: a human report, JSON, and SARIF for CI.

SARIF lets gingernut sit in a pipeline and fail a build on new authorisation
regressions, the same way a SAST gate would — except these are confirmed at
runtime against two real sessions.
"""
from __future__ import annotations

import json

from .model import Finding, Identity, SEVERITY_ORDER

_RESET, _BOLD, _DIM = "\033[0m", "\033[1m", "\033[2m"
_COLOUR = {"critical": "\033[91m", "high": "\033[93m", "medium": "\033[96m",
           "low": "\033[92m", "info": "\033[2m"}


def human(findings: list[Finding], stats: dict, identities: list[Identity],
          no_colour: bool = False) -> str:
    def c(code):
        return "" if no_colour else code

    lines = [f"\n{c(_BOLD)}gingernut{c(_RESET)} — differential authorisation test",
             f"{c(_DIM)}{'=' * 64}{c(_RESET)}"]
    hdr = {i.name: i.headers for i in identities}
    owner = identities[0].name
    lines.append(f"owner: {owner}   replayed as: "
                 f"{', '.join(i.name for i in identities[1:]) or '(none)'}")
    lines.append(f"requests: {stats['requests']}  sent: {stats['sent']}  "
                 f"skipped: scope {stats['skipped_scope']}, "
                 f"writes {stats['skipped_write']}, dupes {stats['skipped_dupe']}")

    if not findings:
        lines.append(f"\n{c(_COLOUR['low'])}No cross-user access found.{c(_RESET)} "
                     "Access controls held for every replayed request.")
        return "\n".join(lines) + "\n"

    conf = sum(f.confirmed for f in findings)
    lines.append(f"\n{c(_BOLD)}{len(findings)} finding(s){c(_RESET)} "
                 f"({conf} canary-confirmed, {len(findings) - conf} to verify):\n")
    for i, f in enumerate(findings, 1):
        tag = "CONFIRMED" if f.confirmed else "UNCONFIRMED"
        lines.append(f"{c(_COLOUR[f.severity])}[{f.severity.upper()}] "
                     f"{f.kind} · {tag}{c(_RESET)}  (as {f.identity})")
        lines.append(f"  {f.method} {f.url}")
        lines.append(f"  owner {f.owner_status} -> replay {f.replay_status}")
        lines.append(f"  {f.evidence}")
        if f.id_locations:
            lines.append(f"  object refs: {'; '.join(f.id_locations)}")
        lines.append(f"{c(_DIM)}  repro:{c(_RESET)}")
        for cl in f.curl(hdr.get(f.identity, {})).splitlines():
            lines.append(f"    {cl}")
        if i != len(findings):
            lines.append("")
    return "\n".join(lines) + "\n"


def as_json(findings: list[Finding], stats: dict) -> str:
    return json.dumps({
        "tool": "gingernut",
        "stats": stats,
        "findings": [{
            "severity": f.severity, "kind": f.kind, "confirmed": f.confirmed,
            "identity": f.identity, "method": f.method, "url": f.url,
            "owner_status": f.owner_status, "replay_status": f.replay_status,
            "evidence": f.evidence, "object_refs": f.id_locations,
        } for f in findings],
    }, indent=2) + "\n"


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning",
                "low": "note", "info": "note"}


def as_sarif(findings: list[Finding]) -> str:
    rules, results = {}, []
    for f in findings:
        rule_id = f"gingernut/{f.kind.lower()}"
        rules.setdefault(rule_id, {
            "id": rule_id,
            "name": f.kind,
            "shortDescription": {"text": f"{f.kind} — cross-user access"},
            "properties": {"security-severity": _sec_severity(f.severity)},
        })
        results.append({
            "ruleId": rule_id,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.evidence} ({f.method} {f.url} as {f.identity})"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.url}}}],
            "properties": {"confirmed": f.confirmed, "identity": f.identity},
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "gingernut",
                "informationUri": "https://github.com/b1scu1td3stroy3r/gingernut",
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2) + "\n"


def _sec_severity(sev: str) -> str:
    return {"critical": "9.8", "high": "8.1", "medium": "5.3",
            "low": "3.1", "info": "0.0"}[sev]


def worst_severity(findings: list[Finding]) -> str | None:
    if not findings:
        return None
    return max((f.severity for f in findings), key=SEVERITY_ORDER.index)
