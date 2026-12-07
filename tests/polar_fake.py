"""A fake Polar server on 127.0.0.1 and its recorded responses (test material only; never shipped).

Provenance: copied from RepoGrant `../RepoScope/action/tests/polar_fake.py` at RepoScope commit
ca8a8ae8a917bf51f7e589d6f784a114dbebb187 (last change to the file: 6cf522f; file sha256
ef8fe952867ef85f1a455a34c2a691e220f64185bd9a963df4e714d7e1bb8a5b). Adapted for IsoCheck: this paragraph, the
sentinel's environment variable (ISOCHECK_TEST_KEY_SENTINEL) and prefix (ick_sentinel_), and the comment on the
test identifiers. It lives in tests/, not wrapper/: wrapper/ ships in the Action, this file must not.

The shapes follow FlagParity's T-4 / T-5 fixtures (../FlagBound/action/tests/test_t4.py and licence_harness.py at
commit 5a4903f): recorded responses (the documented 200 ValidatedLicenseKey body, the documented 404
ResourceNotFound body, 4xx / 5xx / 429 bodies), redirects (3xx with a Location to a second fake server) and
transport failures (hang, slow drip, connection closed, garbage status line, truncated body, oversized body). They
were first written from the shapes FlagParity recorded from Polar's API reference (read 2026-11-27).

IsoCheck T-11: the 200 and 404 bodies now follow IsoCheck's own measurement against Polar's sandbox (T-10,
2026-12-06; BUSINESS-PHASE2-10.md §2, reports/business-phase2-10/sandbox-run.json):
  * 200 (`granted()`): the field set of the recorded body (`body_shape` of case a), with made-up values. Among the
    fields the adapter does not read: `member` is an object and `member_id` a string (not null), `activation` is
    null, `modified_at` is a string. The adapter reads `status`, `benefit_id` and `expires_at` only.
  * 404: `error` is always "ResourceNotFound"; `detail` is one of three texts: "Not found" (`NOT_FOUND`: an unknown
    key, or a key of another organisation), "License key does not match given benefit." (`NOT_FOR_BENEFIT`: a key
    of the organisation sent, under another benefit), "License key is no longer active." (`NO_LONGER_ACTIVE`: a
    revoked or a disabled key: Polar answers these with the 404, not with a 200 whose `status` is revoked /
    disabled). The adapter reads `error` only on a 404.
Not measured (BUSINESS-PHASE2-10.md §4, closed as not measured): an expired key and the 429; those shapes stay the
earlier ones (`lockout` is FlagParity's sandbox measurement).

Two ways to answer:
  * `scenario`: a callable(handler) that writes the response (unit tests of the adapter, one request at a time);
  * `behaviours[key]`: chosen by the key received (Action runs, many keys at once):
      ("200", expires_at) | ("404",) | ("revoked",) | ("disabled",) | ("status", code) | ("429", retry_after | None)
      | ("rate", per_second, expires_at)
      | ("lockout", seconds): Polar's measured 429 (FlagParity BZ-12, sandbox 2026-11-30): an empty body and a
        Retry-After counting down from `seconds` from the first request for that key (RepoGrant BR-52)
      ("revoked",) and ("disabled",) give the measured 404 `NO_LONGER_ACTIVE`.
  * `registry` (None by default, so the two ways above are unchanged): {key: (organization_id, benefit_id)} or
    (organization_id, benefit_id, benefit_id_in_the_200_body). Polar's lookup as measured in T-10: a key is found
    only within the organisation sent (otherwise `NOT_FOUND`) and only for the benefit sent (a key of that
    organisation under another benefit: `NOT_FOR_BENEFIT`). A found key is then answered by `behaviours[key]`
    (default: `NOT_FOUND`), its 200 body carrying the key's own identifiers.
The server keeps what it received in memory only and logs nothing.
"""
import email.utils
import json
import os
import secrets
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PATH = "/v1/customer-portal/license-keys/validate"
SENTINEL = os.environ.get("ISOCHECK_TEST_KEY_SENTINEL") or ("ick_sentinel_" + secrets.token_hex(20))
ORG = "3c9e1f2a-7b4d-4e6f-a1c2-5d8e9f0a1b2c"        # test identifiers, not IsoCheck's own (licence_config.py)
BENEFIT = "6e2d4c8a-1f3b-4a5c-9d7e-2b4f6a8c0e1d"
OTHER_BENEFIT = "0b1c2d3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e"
EMAIL = "customer-pii@example.com"   # in the fake 200 body; must never come back out
CUSTOMER_NAME = "Customer Name"
FAR_EXPIRY = "2027-11-27T00:00:00Z"
NOT_FOUND = {"error": "ResourceNotFound", "detail": "Not found"}                                  # T-10 b, c
NOT_FOR_BENEFIT = {"error": "ResourceNotFound", "detail": "License key does not match given benefit."}  # T-10 d
NO_LONGER_ACTIVE = {"error": "ResourceNotFound", "detail": "License key is no longer active."}  # T-10 f, g
_lock = threading.Lock()
RELEASE = [threading.Event()]


def key(name):
    return "%s-%s" % (SENTINEL, name)


def granted(k, expires_at="2027-11-27T09:30:00.123456Z", **over):
    """The 200 body: the field set recorded from Polar's sandbox (T-10 case a), with made-up values. It echoes the
    key and carries customer data (name, e-mail in `customer`, `user` and `member`), as the real one does."""
    cust = "7e6d5c4b-3a2f-4e1d-9c0b-a1b2c3d4e5f6"
    doc = {"id": "5d1c0f9e-2a3b-4c5d-8e7f-0a1b2c3d4e5f", "created_at": "2026-11-27T00:00:00.000000Z",
           "modified_at": "2026-11-26T12:00:00.000000Z", "organization_id": ORG, "customer_id": cust,
           "customer": {"id": cust, "created_at": "2026-11-27T00:00:00.000000Z",
                        "modified_at": "2026-11-27T00:00:00.000000Z", "metadata": {}, "external_id": None,
                        "email": EMAIL, "email_verified": True, "type": "individual", "name": CUSTOMER_NAME,
                        "billing_name": CUSTOMER_NAME, "billing_address": {"country": "JP"}, "tax_id": None,
                        "locale": "en", "organization_id": ORG, "deleted_at": None,
                        "avatar_url": "https://avatar.example/c.png", "default_payment_method_id": None,
                        "first_user_event_at": None},
           "user_id": cust, "user": {"id": cust, "email": EMAIL, "public_name": "C",
                                     "avatar_url": "https://avatar.example/c.png"},
           "member_id": "8f7e6d5c-4b3a-4f2e-8d1c-0b9a8f7e6d5c",
           "member": {"id": "8f7e6d5c-4b3a-4f2e-8d1c-0b9a8f7e6d5c", "email": EMAIL, "external_id": None},
           "benefit_id": BENEFIT, "key": k, "display_key": "****-" + k[-6:],
           "status": "granted", "limit_activations": None, "usage": 0, "limit_usage": None, "validations": 3,
           "last_validated_at": "2026-11-26T12:00:00.000000Z", "expires_at": expires_at, "activation": None}
    doc.update(over)
    return doc


def without(doc, name):
    d = dict(doc)
    del d[name]
    return d


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def server_bind(self):  # no reverse lookup of the host name (FlagParity measured 35 s on one macOS build)
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = "127.0.0.1", self.server_address[1]


class FakePolar(object):
    def __init__(self):
        fake = self
        self.requests = []
        self.behaviours = {}
        self.window = []
        self.scenario = None
        self.registry = None
        self.lockouts = {}        # for ("lockout", s): key -> monotonic time of its first request

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):  # the default writes request lines to stderr
                pass

            def _any(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                rec = {"method": self.command, "path": self.path, "headers": {k.lower(): v for k, v in
                                                                              self.headers.items()},
                       "body": body, "t": time.monotonic(), "status": None}
                with _lock:
                    fake.requests.append(rec)
                if fake.scenario is not None:
                    fake.scenario(self)
                else:
                    fake.by_key(self, rec)

            do_POST = do_GET = do_PUT = _any

        self.server = _Server(("127.0.0.1", 0), H)
        self.port = self.server.server_address[1]
        self.base = "http://127.0.0.1:%d" % self.port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    # -- by key (Action runs) --------------------------------------------------------------------------------------
    def by_key(self, h, rec):
        try:
            body = json.loads(rec["body"].decode("utf-8"))
        except ValueError:
            body = {}
        if self.registry is not None:
            status, doc, headers = self.by_registry(h, rec, body)
            rec["status"] = status
            send(h, status, doc, headers)
            return
        if h.path != PATH or not isinstance(body, dict) or set(body) != {"key", "organization_id", "benefit_id"} \
                or body.get("organization_id") != ORG or body.get("benefit_id") != BENEFIT:
            status, doc, headers = 422, {"detail": [{"loc": ["body"], "msg": "bad request", "type": "value_error"}]}, []
        else:
            rec["key"] = body["key"]
            status, doc, headers = self.answer(body["key"])
        rec["status"] = status
        send(h, status, doc, headers)

    def by_registry(self, h, rec, body):
        bad = (422, {"detail": [{"loc": ["body"], "msg": "bad request", "type": "value_error"}]}, [])
        if h.path != PATH or not isinstance(body, dict) or set(body) != {"key", "organization_id", "benefit_id"} \
                or not all(isinstance(body[n], str) for n in body):
            return bad
        k = rec["key"] = body["key"]
        rec["sent"] = {"organization_id": body["organization_id"], "benefit_id": body["benefit_id"]}
        entry = self.registry.get(k)
        if entry is None or entry[0] != body["organization_id"]:
            return 404, NOT_FOUND, []
        if entry[1] != body["benefit_id"]:
            return 404, NOT_FOR_BENEFIT, []
        status, doc, headers = self.answer(k)
        if status == 200 and isinstance(doc, dict):
            doc = dict(doc, organization_id=entry[0], benefit_id=entry[2] if len(entry) > 2 else entry[1])
        return status, doc, headers

    def answer(self, k):
        b = self.behaviours.get(k, ("404",))
        if b[0] == "200":
            return 200, granted(k, b[1]), []
        if b[0] == "404":
            return 404, NOT_FOUND, []
        if b[0] in ("revoked", "disabled"):   # T-10 f, g: a 404, not a 200 with that status
            return 404, NO_LONGER_ACTIVE, []
        if b[0] == "status":
            return b[1], {"detail": "x"}, []
        if b[0] == "429":
            return 429, {"detail": "Too Many Requests"}, ([("Retry-After", str(b[1]))] if b[1] is not None else [])
        if b[0] == "lockout":
            with _lock:
                start = self.lockouts.setdefault(k, time.monotonic())
            left = max(0, int(round(b[1] - (time.monotonic() - start))))
            return 429, b"", [("Retry-After", str(left))]
        if b[0] == "rate":  # 429 + Retry-After: 1 above `per_second` requests in the last second
            t = time.monotonic()
            with _lock:
                self.window = [x for x in self.window if t - x < 1.0]
                over = len(self.window) >= b[1]
                if not over:
                    self.window.append(t)
            if over:
                return 429, {"detail": "Too Many Requests"}, [("Retry-After", "1")]
            return 200, granted(k, b[2]), []
        raise AssertionError("unknown behaviour")

    def count(self, k):
        with _lock:
            return sum(1 for r in self.requests if r.get("key") == k)

    def statuses(self, k):
        with _lock:
            return [r["status"] for r in self.requests if r.get("key") == k]


# ------------------------------------------------------------------------------------------ response writers
def send(h, status, body=b"", headers=(), auto=True):
    if not isinstance(body, bytes):
        body = json.dumps(body).encode()
    if auto:
        h.send_response(status)
    else:
        h.send_response_only(status)
    hs = dict(headers)
    hs.setdefault("Content-Type", "application/json")
    hs.setdefault("Content-Length", str(len(body)))
    for k, v in hs.items():
        h.send_header(k, v)
    h.end_headers()
    h.wfile.write(body)


def json_resp(status, doc, headers=()):
    return lambda h: send(h, status, doc, headers)


def raw_resp(status, data, ctype="application/json", headers=()):
    return lambda h: send(h, status, data, dict(headers, **{"Content-Type": ctype}))


def truncated(k):
    def w(h):
        h.send_response(200)
        h.send_header("Content-Type", "application/json")
        h.send_header("Content-Length", "600")
        h.end_headers()
        h.wfile.write(json.dumps(granted(k)).encode()[:40])
        h.wfile.flush()
        h.close_connection = True
    return w


def too_large(max_bytes):
    return lambda h: send(h, 200, b"{" + b" " * max_bytes + b"}")


def hang(h):
    RELEASE[0].wait(8)


def slow_drip(h):
    h.wfile.write(b"HTTP/1.1 200 OK\r\n")
    h.wfile.flush()
    end = time.monotonic() + 6
    while time.monotonic() < end and not RELEASE[0].is_set():
        try:
            h.wfile.write(b"X-Pad: a\r\n")
            h.wfile.flush()
        except OSError:
            return
        time.sleep(0.2)


def close_silently(h):
    h.close_connection = True


def garbage_status(h):
    h.wfile.write(b"HELLO WORLD\r\n\r\n")
    h.close_connection = True


def retry_after_date(h):
    now = time.time()
    send(h, 429, {"detail": "rate limited"}, auto=False,
         headers={"Date": email.utils.formatdate(now, usegmt=True),
                  "Retry-After": email.utils.formatdate(now + 3, usegmt=True)})


def redirect_to(target_base, code):
    return lambda h: send(h, code, b"", {"Location": target_base + PATH})
