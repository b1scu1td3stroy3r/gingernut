# gingernut

[![tests](https://github.com/b1scu1td3stroy3r/gingernut/actions/workflows/tests.yml/badge.svg)](https://github.com/b1scu1td3stroy3r/gingernut/actions/workflows/tests.yml)

Differential authorisation tester. Part of the Biscuit family — pairs with
[crumbtrail](https://github.com/b1scu1td3stroy3r/crumbtrail) (maps the attack
surface) and [crumble](https://github.com/b1scu1td3stroy3r/crumble) (triages
serialised blobs).

Broken object-level authorisation — IDOR / BOLA, top of the OWASP API list —
is the bug scanners can't see. The request is perfectly well-formed; only the
*context* (this object belongs to someone else) makes it a vulnerability.
There's no payload to match and no signature to write. The only reliable way
to find it is to take requests one user is allowed to make and **replay them
as a different user**, then check whether the second user got the first's data.

That's gingernut.

```
$ gingernut --har alice.har --profiles ids.json --scope api.example.com

[HIGH] BOLA · CONFIRMED  (as bob)
  GET https://api.example.com/api/notes/1001
  owner 200 -> replay 200
  bob received the owner's canary 'alice@corp.example' in a 200 response — reading alice's object.
  object refs: path segment '1001' (numeric)
  repro:
    curl -i -X GET https://api.example.com/api/notes/1001 \
         -H 'Cookie: session=bob'
```

## The idea: canary confirmation

Most two-user tools drown you in false positives, because "both users got a
200" isn't a bug — a shared dashboard returns 200 to everyone. gingernut cuts
through that with a **canary**: a string that appears in one identity's own
authorised responses and nobody else's (their user id, email, account number).

- The **owner's** canary turns up in **another** identity's response → that
  identity is reading the owner's object. **Confirmed.**
- An identity's **own** canary turns up in its response → the endpoint scoped
  correctly to the caller. **Suppressed**, not reported.
- No canaries set → gingernut falls back to body-shape similarity and labels
  the finding **unconfirmed**, so you know to verify by hand.

That ordering is the whole tool: it's why the confirmed findings are worth
acting on and the noise stays quiet.

## Install

```bash
pipx install git+https://github.com/b1scu1td3stroy3r/gingernut
```

Or run it straight from a clone — pure standard library, nothing to install:

```bash
git clone https://github.com/b1scu1td3stroy3r/gingernut && cd gingernut
python -m gingernut --help
```

Needs Python 3.10+.

## Use

1. **Capture** the owner's session as a HAR (browser devtools → Network →
   "Save all as HAR", or any intercepting proxy).
2. **Describe the identities** in a small JSON file. The first entry is the
   owner; the rest get the owner's requests replayed at them:

   ```json
   {
     "alice":     { "headers": { "Cookie": "session=A…" }, "canary": "alice@corp" },
     "bob":       { "headers": { "Cookie": "session=B…" }, "canary": "bob@corp" },
     "anonymous": { "anonymous": true }
   }
   ```

3. **Run it**, naming the hosts you're allowed to hit:

   ```bash
   gingernut --har alice.har --profiles ids.json --scope api.example.com
   gingernut --har alice.har --profiles ids.json --scope example.com --json
   gingernut --har alice.har --profiles ids.json --scope example.com \
             --include-writes --fail-on high --sarif > authz.sarif
   ```

Instead of `--har` you can pass `--requests reqs.json`, a plain
`[{method, url, headers, body}]` list, for scripted runs.

## Try it now

A deliberately-broken demo app ships in `examples/`:

```bash
python examples/vulnerable_server.py 8070 &
gingernut --requests examples/requests.json --profiles examples/profiles.json \
          --scope 127.0.0.1 --no-baseline
```

You'll get a **confirmed BOLA** on `/api/notes/1001` (Bob reads Alice's note),
a **BFLA** on `/admin/stats` (an ordinary user reaches an admin route), and —
correctly — **nothing** on `/api/profile`, which returns each caller's own data.

## What it reports

| kind | meaning |
|---|---|
| **BOLA** | the replayed request carries an object reference and another identity reached that object (IDOR) |
| **BFLA** | a function/endpoint with no object id that a lower-privilege identity reached |
| **auth-bypass** | the anonymous identity reached something the owner was authenticated for |

Each finding carries a severity, whether it's canary-confirmed, the owner vs
replay status, the object references gingernut located, and a ready-to-paste
`curl` repro. Output is a human report, `--json`, or `--sarif` for a CI gate
(`--fail-on high` exits non-zero so a new authorisation regression breaks the
build).

## Safety

gingernut sends real requests, so it's built to stay on a leash:

- **`--scope` is required.** Any request to a host not on the allowlist is
  skipped, logged, and never sent.
- **Safe methods only by default.** GET/HEAD/OPTIONS are replayed; POST/PUT/
  PATCH/DELETE need `--include-writes` (it warns, and still respects scope).
- **`--dry-run`** prints exactly what would be sent and sends nothing.
- **`--delay`** spaces requests out so you don't hammer a target.
- Redirects are treated as the response, not followed — a 302 to `/login` is a
  denial, not a 200 on the login page.

Only point it at systems you're authorised to test.

## How it decides (for the curious)

For each captured request, gingernut establishes the owner's baseline response,
then replays the same request as each other identity with the owner's auth
headers stripped and the identity's own merged in. The response is classified
by the canary rules above; object references are located from path segments
(numeric, UUID, long tokens) and id-bearing query/body/JSON fields. The classify
logic is one readable function in `engine.py`.

## Extending

- A new signal (e.g. an ETag or a per-object nonce): extend `_classify` in
  `engine.py`.
- A new id shape: add a pattern in `ids.py`.
- A new input format beside HAR: add a loader in `capture.py`.
- A new output: add a renderer in `report.py`.

PRs that add a case the engine gets wrong — ideally with a route in the demo
server — are the most useful kind.

## Tests

```bash
python -m unittest discover -s tests
```

They stand up the bundled vulnerable server on a real port and assert gingernut
confirms the IDOR, flags the BFLA, and leaves the correctly-scoped endpoint
alone.

---
Authorised testing only. gingernut finds and reports cross-user access; it does
not exploit, escalate, or exfiltrate.
