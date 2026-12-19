"""gingernut — differential authorisation tester.

Broken object-level authorisation (BOLA/IDOR) is the bug scanners miss: an
attacker's request is perfectly well-formed, and only the *context* — this
object belongs to someone else — makes it a vulnerability. No signature, no
payload. The only reliable way to find it is to take requests one user is
allowed to make and replay them as a *different* user, then see whether the
second user got the first user's data.

That's gingernut. Give it a capture of what the owner (identity A) did and
session details for one or more other identities (B, an admin, anonymous),
and it replays each request as each identity and compares the responses.

The signal that turns a guess into a finding is the **canary**: a string
unique to A (A's user id, email, account number) that appears in A's own
authorised responses. If A's canary shows up in B's response to the same
request, B is looking at A's data — confirmed, not heuristic.

Safety: gingernut only replays safe methods (GET/HEAD/OPTIONS) unless you
pass --include-writes, every request is checked against a required host
--scope allowlist, and --dry-run shows what it would send without sending.
Only point it at systems you're authorised to test.

Part of the Biscuit family — pairs with crumbtrail (surface) and crumble (blobs).
"""
from __future__ import annotations

__version__ = "0.1.0"
__all__ = ["Request", "Identity", "Finding", "load_har", "load_profiles", "run_audit"]

from .model import Request, Identity, Finding
from .capture import load_har, load_profiles
from .engine import run_audit
