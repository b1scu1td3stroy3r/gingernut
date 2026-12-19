#!/usr/bin/env python3
"""A tiny deliberately-broken app to try gingernut against.

Two users, Alice and Bob, each with a private note and profile.

  GET /api/notes/{id}   VULNERABLE — returns any note, ignoring who's asking (BOLA)
  GET /api/profile      SAFE       — returns only the caller's own profile
  GET /admin/stats      VULNERABLE — no role check, any logged-in user gets it (BFLA)

Sessions are the toy cookies `session=alice` / `session=bob`. Run it:

    python examples/vulnerable_server.py 8070

then point gingernut at it with examples/profiles.json and a HAR (or the
requests list in examples/requests.json). Authorised testing practice only.
"""
from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie

USERS = {
    "alice": {"email": "alice@corp.example", "note_id": "1001"},
    "bob": {"email": "bob@corp.example", "note_id": "1002"},
}
NOTES = {
    "1001": {"owner": "alice", "text": "Alice's private note. canary=alice@corp.example"},
    "1002": {"owner": "bob", "text": "Bob's private note. canary=bob@corp.example"},
}


class Handler(BaseHTTPRequestHandler):
    def _user(self) -> str | None:
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        if "session" in cookie:
            return cookie["session"].value
        return None

    def _send(self, code: int, obj) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        user = self._user()
        path = self.path.split("?")[0]

        if path.startswith("/api/notes/"):
            note_id = path.rsplit("/", 1)[-1]
            if user is None:
                return self._send(401, {"error": "login required"})
            note = NOTES.get(note_id)
            if not note:
                return self._send(404, {"error": "not found"})
            # BUG: never checks note["owner"] == user.
            return self._send(200, {"id": note_id, "text": note["text"]})

        if path == "/api/profile":
            if user is None:
                return self._send(401, {"error": "login required"})
            # SAFE: returns the caller's own data only.
            return self._send(200, {"user": user, "email": USERS[user]["email"]})

        if path == "/admin/stats":
            if user is None:
                return self._send(401, {"error": "login required"})
            # BUG: no admin role check — any authenticated user gets it.
            return self._send(200, {"users": len(USERS), "secret": "admin-only metric"})

        return self._send(404, {"error": "no such route"})

    def log_message(self, *_):  # quiet
        pass


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8070
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"vulnerable demo on http://127.0.0.1:{port}  (Ctrl-C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
