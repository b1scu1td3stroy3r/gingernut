"""gingernut CLI.

    gingernut --har owner.har --profiles ids.json --scope api.target.com
    gingernut --har owner.har --profiles ids.json --scope target.com --json
    gingernut --requests reqs.json --profiles ids.json --scope target.com \\
              --include-writes --fail-on high --sarif > authz.sarif

Capture `owner.har` as the owner (identity A) in devtools/a proxy, describe
each identity in `ids.json` (first = owner), and gingernut replays the owner's
requests as the others. Only hosts named in --scope are ever contacted.
"""
from __future__ import annotations

import argparse
import sys

from .capture import load_har, load_profiles, load_requests_json
from .engine import AuditConfig, run_audit
from .model import SEVERITY_ORDER
from . import report

_BANNER = ("gingernut sends real requests to the target as each identity. "
           "Only run it against systems you are authorised to test.")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="gingernut",
        description="Differential authorisation (BOLA/IDOR/BFLA) tester.")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--har", help="HAR capture of the owner's session")
    src.add_argument("--requests", help="JSON request list [{method,url,headers,body}]")
    p.add_argument("--profiles", required=True,
                   help="JSON identities file (first entry is the owner)")
    p.add_argument("--scope", required=True,
                   help="comma-separated host allowlist; nothing else is contacted")
    p.add_argument("--include-writes", action="store_true",
                   help="also replay POST/PUT/PATCH/DELETE (off by default)")
    p.add_argument("--dry-run", action="store_true",
                   help="list what would be sent, send nothing")
    p.add_argument("--delay", type=float, default=0.0,
                   help="seconds to wait between requests")
    p.add_argument("--timeout", type=float, default=15.0, help="per-request timeout")
    p.add_argument("--no-baseline", action="store_true",
                   help="use the capture's owner response instead of re-requesting as owner")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.add_argument("--sarif", action="store_true", help="SARIF output (for CI)")
    p.add_argument("--no-colour", "--no-color", action="store_true")
    p.add_argument("--quiet", action="store_true", help="suppress per-request progress")
    p.add_argument("--fail-on", choices=SEVERITY_ORDER,
                   help="exit non-zero if any finding is at or above this severity")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    requests = load_har(args.har) if args.har else load_requests_json(args.requests)
    identities = load_profiles(args.profiles)
    if len(identities) < 2:
        print("Need at least two identities (owner + one to replay as).", file=sys.stderr)
        return 2

    config = AuditConfig(
        scope={s.strip().lower() for s in args.scope.split(",") if s.strip()},
        include_writes=args.include_writes,
        dry_run=args.dry_run,
        delay=args.delay,
        timeout=args.timeout,
        verify_baseline=not args.no_baseline,
    )

    structured = args.json or args.sarif
    if not structured:
        print(_BANNER, file=sys.stderr)
    log = (lambda m: None) if (args.quiet or structured) else (lambda m: print(m, file=sys.stderr))

    findings, stats = run_audit(requests, identities, config, log=log)

    if args.sarif:
        sys.stdout.write(report.as_sarif(findings))
    elif args.json:
        sys.stdout.write(report.as_json(findings, stats))
    else:
        sys.stdout.write(report.human(findings, stats, identities, no_colour=args.no_colour))

    if args.fail_on:
        threshold = SEVERITY_ORDER.index(args.fail_on)
        if any(SEVERITY_ORDER.index(f.severity) >= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
