"""End-to-end tests against the bundled vulnerable server.

Each test starts examples/vulnerable_server.py on a real port, builds the
owner's (Alice's) requests, and runs gingernut as Bob and anonymous. The
engine must:

  - flag GET /api/notes/1001 (Alice's note) as a CONFIRMED BOLA when replayed
    as Bob — Alice's canary comes back in Bob's response;
  - NOT flag GET /api/profile — it returns each caller's own data (Bob's
    canary, not Alice's);
  - flag GET /admin/stats replayed as anonymous as an auth-bypass.

Standard library only: python -m unittest.
"""
import importlib.util
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from gingernut.engine import AuditConfig, run_audit
from gingernut.model import Identity, Request
from gingernut import report

ROOT = Path(__file__).resolve().parents[1]


def _load_server_module():
    spec = importlib.util.spec_from_file_location(
        "vuln_server", ROOT / "examples" / "vulnerable_server.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class LiveServer:
    def __enter__(self):
        mod = _load_server_module()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return self

    def url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


def identities():
    return [
        Identity("alice", headers={"Cookie": "session=alice"}, canary="alice@corp.example"),
        Identity("bob", headers={"Cookie": "session=bob"}, canary="bob@corp.example"),
        Identity("anonymous", anonymous=True),
    ]


def config(server):
    return AuditConfig(scope={"127.0.0.1"}, verify_baseline=True)


class EndToEnd(unittest.TestCase):
    def test_idor_note_is_confirmed_bola(self):
        with LiveServer() as s:
            reqs = [Request("GET", s.url("/api/notes/1001"),
                            headers={"Cookie": "session=alice"})]
            findings, _ = run_audit(reqs, identities(), config(s))
        bola = [f for f in findings if f.kind == "BOLA" and f.identity == "bob"]
        self.assertTrue(bola, "Bob reading Alice's note should be flagged")
        self.assertTrue(bola[0].confirmed, "canary match should mark it confirmed")
        self.assertEqual(bola[0].severity, "high")
        self.assertTrue(bola[0].id_locations, "the note id should be located")

    def test_own_profile_is_not_flagged(self):
        with LiveServer() as s:
            reqs = [Request("GET", s.url("/api/profile"),
                            headers={"Cookie": "session=alice"})]
            findings, _ = run_audit(reqs, identities(), config(s))
        self.assertEqual(findings, [], "each identity sees only its own profile")

    def test_admin_stats_is_bfla_for_authenticated_nonadmin(self):
        # /admin/stats requires login, so anonymous is correctly denied (401);
        # the real flaw is that Bob, an authenticated non-admin, still gets it.
        # No per-user canary on that endpoint, so it surfaces via the heuristic
        # (same-shape body) path and is reported unconfirmed.
        with LiveServer() as s:
            reqs = [Request("GET", s.url("/admin/stats"),
                            headers={"Cookie": "session=alice"})]
            findings, _ = run_audit(reqs, identities(), config(s))
        anon = [f for f in findings if f.identity == "anonymous"]
        self.assertEqual(anon, [], "anonymous is correctly denied (401)")
        bob = [f for f in findings if f.identity == "bob"]
        self.assertTrue(bob, "Bob reaching an admin endpoint should be flagged")
        self.assertEqual(bob[0].kind, "BFLA")
        self.assertFalse(bob[0].confirmed, "no canary here, so heuristic/unconfirmed")

    def test_scope_allowlist_blocks_out_of_scope_hosts(self):
        with LiveServer() as s:
            reqs = [Request("GET", "http://evil.example/api/notes/1001",
                            headers={"Cookie": "session=alice"})]
            cfg = AuditConfig(scope={"127.0.0.1"})
            findings, stats = run_audit(reqs, identities(), cfg)
        self.assertEqual(findings, [])
        self.assertEqual(stats["sent"], 0)
        self.assertEqual(stats["skipped_scope"], 1)

    def test_writes_are_skipped_without_flag(self):
        with LiveServer() as s:
            reqs = [Request("POST", s.url("/api/notes/1001"),
                            headers={"Cookie": "session=alice"})]
            cfg = AuditConfig(scope={"127.0.0.1"}, include_writes=False)
            _, stats = run_audit(reqs, identities(), cfg)
        self.assertEqual(stats["skipped_write"], 1)
        self.assertEqual(stats["sent"], 0)

    def test_dry_run_sends_nothing(self):
        with LiveServer() as s:
            reqs = [Request("GET", s.url("/api/notes/1001"),
                            headers={"Cookie": "session=alice"})]
            cfg = AuditConfig(scope={"127.0.0.1"}, dry_run=True)
            findings, stats = run_audit(reqs, identities(), cfg)
        self.assertEqual((findings, stats["sent"]), ([], 0))


class Reporting(unittest.TestCase):
    def test_sarif_and_json_render(self):
        with LiveServer() as s:
            reqs = [Request("GET", s.url("/api/notes/1001"),
                            headers={"Cookie": "session=alice"})]
            findings, stats = run_audit(reqs, identities(), config(s))
        self.assertIn("gingernut/bola", report.as_sarif(findings))
        self.assertIn('"confirmed": true', report.as_json(findings, stats))
        self.assertEqual(report.worst_severity(findings), "high")


class Ids(unittest.TestCase):
    def test_object_ids_detected(self):
        from gingernut.ids import object_ids
        locs = object_ids("http://t/api/users/42/orders/ab12cd34ef56ab78?doc=9")
        joined = " ".join(locs)
        self.assertIn("42", joined)
        self.assertIn("doc=9", joined)


if __name__ == "__main__":
    unittest.main()
