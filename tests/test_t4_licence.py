"""T-4 tests (BUSINESS-PHASE1-DESIGN.md §9.1, §14 T-4; BUSINESS-PHASE2-4.md): the licence modules copied from
RepoGrant, the names and numbers, FREE_UNCONFIGURED (identifiers unset -> free, nothing sent, whatever the key),
the fields read and sent (C6), and that the key and the customer's data end up in no log, cache or output.

T-11 (BUSINESS-PHASE2-11.md): licence_config.py now carries IsoCheck's own identifiers. The unset state of §9.1 is
still tested, with the identifiers set to None in memory (§12.2 step 5: "the free tests when unset stay"). The fake
server's 200 and 404 bodies follow IsoCheck's own sandbox measurement (T-10), checked against its record when the
development repository is present (T10Record).

    python3 -B -m unittest discover -s action/tests -v      (from the development repository root)

RepoGrant's T-4 / T-5 unit tests (RepoScope action/tests/test_build3.py: T4Copy, C6Adapter, T5StateMachine,
T5Retries; test_fp_j78.py: FpJ78Retries, FpJ78Adapter) are ported here with the IsoCheck names. One is inverted on
purpose: RepoGrant's test_unset_identifiers_fail_open_and_send_nothing (RG J-37: unset identifiers + a key ->
PAID_UNVERIFIED) is FreeUnconfigured here (§9.1: -> FREE_UNCONFIGURED). The Action-level tests of build 3 need the
licence step in action.yml, which is T-5.

Nothing reaches a real host. In this process every name resolution goes through a guard that lets only loopback
through (others fail as DNS errors and are recorded). Polar is the fake server on 127.0.0.1 (tests/polar_fake.py).
Every temporary directory of this module is under one root, which ZZNoLeak scans for the key sentinel last.
"""
import ast
import contextlib
import datetime as _dt
import hashlib
import io
import json
import logging
import os
import pickle
import random
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
TESTS = os.path.dirname(os.path.abspath(__file__))
ACTION = os.path.dirname(TESTS)
DEV_REPO = os.path.dirname(ACTION)
sys.path.insert(0, TESTS)
sys.path.insert(0, ACTION)

import polar_fake as F  # noqa: E402
from wrapper import licence as L, licence_config, licence_state as LS, licence_verify as LV, polar  # noqa: E402

UTC = _dt.timezone.utc
T0 = _dt.datetime(2026, 12, 5, 12, 0, 0, tzinfo=UTC)
D, HR = _dt.timedelta(days=1), _dt.timedelta(hours=1)
LOOPBACK = ("127.0.0.1", "localhost", "::1")

# ---- the copy (BUSINESS-PHASE2-4.md §1) ---------------------------------------------------------------------------
RG_ACTION = os.path.join(os.path.dirname(DEV_REPO), "RepoScope", "action")
RG_COMMIT = "ca8a8ae8a917bf51f7e589d6f784a114dbebb187"   # RepoScope HEAD when copied (2026-12-05)
RG_SHA256 = {  # the copied files as they are at RG_COMMIT (sha256 of the file bytes)
    "wrapper/licence.py": "224ac87aeab70a65a6253c234196546ff69781637a339b4e3da9fb5f7fc59397",
    "wrapper/licence_config.py": "7c7ed013da408a273dd1b25cfe741066e428f69f289995ff089cf6ecf50f67bf",
    "wrapper/licence_state.py": "152e446e935787a7c5e54b2dd292a926025d6a7f57650097759d621ac2f5726d",
    "wrapper/licence_verify.py": "a17c84ac51b335719af2b7be39c04ac0cf3a488f32c6289fef5280f02fb70207",
    "wrapper/polar.py": "1497867150b58f4e694e833cbe1c8edd9e0956f70368bd312c553bc86f722e81",
    "tests/polar_fake.py": "ef8fe952867ef85f1a455a34c2a691e220f64185bd9a963df4e714d7e1bb8a5b",
}
KEY_FILES = ("licence.py", "licence_config.py", "licence_state.py", "licence_verify.py", "polar.py")
# the only string constants that differ from RepoGrant's code: IsoCheck name -> RepoGrant name
RENAMED = {"isocheck.licence-state/v1": "repogrant.licence-state/v1",
           "isocheck.licence-cache/v1": "repogrant.licence-cache/v1",
           "isocheck-lic-v1-": "repogrant-lic-v1-", "isocheck-licence-cache": "repogrant-licence-cache",
           "isocheck-action": "repogrant-action", "isocheck-licence-polar": "repogrant-licence-polar",
           "ISOCHECK_TEST_KEY_SENTINEL": "REPOGRANT_TEST_KEY_SENTINEL", "ick_sentinel_": "rgk_sentinel_"}
# IsoCheck's additions to a copied file (§9.1 FREE_UNCONFIGURED, and the output file name), left out of the
# comparison with RepoGrant's code; each must be there and must not be in RepoGrant's file.
#   assigns: top-level assignments; defs: top-level functions; guards: `if not <name>(...)` statements inside
#   functions; args: (function, parameter) added; tuple_items: string items added to top-level tuples;
#   tries: (function, called name): a `try: <name>(...)` with one `except OSError` handler, unwrapped to the bare call
#   (ACTION-AUDIT.md L-2, 2026-12-20: run() keeps the decided state when the cache record cannot be written)
IC_ADDED = {
    "licence_state.py": {"assigns": {"FILENAME"}, "defs": {"free_unconfigured"}, "guards": set(), "args": set(),
                         "tuple_items": {"FREE_UNCONFIGURED"}, "tries": set()},
    "licence.py": {"assigns": {"_UUID"}, "defs": {"identifiers_set"}, "guards": {"identifiers_set"},
                   "args": {("prepare", "benefit_id")}, "tuple_items": set(), "tries": {("run", "write_record")}},
}
NO_ADDITIONS = {"assigns": set(), "defs": set(), "guards": set(), "args": set(), "tuple_items": set(),
                "tries": set()}
IDENTIFIERS = ("ORGANIZATION_ID", "BENEFIT_ID")   # licence_config: RepoGrant's values vs IsoCheck's own
T10_RECORD = os.path.join(DEV_REPO, "reports", "business-phase2-10", "sandbox-run.json")   # T-10's measurement


def unset_identifiers():
    """The build with the identifiers unset (None), in memory only: the FREE_UNCONFIGURED state of §9.1."""
    return mock.patch.multiple(licence_config, ORGANIZATION_ID=None, BENEFIT_ID=None)

_guard = {"blocked": [], "orig": None}
_TMP = {"root": None}


def _guard_getaddrinfo(host, *a, **kw):
    h = host.decode() if isinstance(host, bytes) else host
    if h not in LOOPBACK:
        _guard["blocked"].append((h, a[0] if a else kw.get("port")))
        raise socket.gaierror(socket.EAI_NONAME, "blocked by the T-4 test guard (no real network)")
    return _guard["orig"](host, *a, **kw)


def setUpModule():
    _guard["orig"] = socket.getaddrinfo
    socket.getaddrinfo = _guard_getaddrinfo
    _TMP["root"] = tempfile.mkdtemp(prefix="isocheck-t4-")


def tearDownModule():
    socket.getaddrinfo = _guard["orig"]
    F.RELEASE[0].set()
    if _TMP["root"]:
        shutil.rmtree(_TMP["root"], ignore_errors=True)


def tmpdir():
    return tempfile.mkdtemp(dir=_TMP["root"])


def read(p, mode="r"):
    with open(p, mode, **({} if "b" in mode else {"encoding": "utf-8"})) as fh:
        return fh.read()


def sha(b):
    return hashlib.sha256(b if isinstance(b, bytes) else b.encode("utf-8")).hexdigest()


@contextlib.contextmanager
def captured():
    """stdout, stderr and every logging record (root logger, DEBUG) while the block runs."""
    out, err, records = io.StringIO(), io.StringIO(), []

    class Grab(logging.Handler):
        def emit(self, record):
            records.append(self.format(record))

    root = logging.getLogger()
    handler, old = Grab(level=logging.DEBUG), root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            yield lambda: out.getvalue() + err.getvalue() + "\n".join(records)
    finally:
        root.removeHandler(handler)
        root.setLevel(old)


# ================================================================================================ T-4: the copy
class T4Copy(unittest.TestCase):
    """The five modules are RepoGrant's code at RG_COMMIT; only the names in RENAMED, the identifiers (IsoCheck's
    own) and the additions in IC_ADDED differ (docstrings and comments are not compared). The fake server was
    RepoGrant's too; since T-11 its bodies follow IsoCheck's own measurement (T-10), so its code is no longer
    compared, only its provenance (test_fake_server_provenance)."""

    @staticmethod
    def code_of(src, renames=None, added=NO_ADDITIONS, identifiers=False):
        tree = ast.parse(src)
        keep = []
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name in added["defs"]:
                continue
            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id in added["assigns"]
                                                    for t in node.targets):
                continue
            if identifiers and isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id in IDENTIFIERS
                                                                    for t in node.targets):
                node.value = ast.Constant("<identifier>")
            keep.append(node)
        tree.body = keep
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef, ast.AsyncFunctionDef)) and node.body \
                    and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant) \
                    and isinstance(node.body[0].value.value, str):
                node.body[0].value.value = "<docstring>"
            if isinstance(node, ast.FunctionDef):
                node.body = [s for s in node.body if not T4Copy._is_guard(s, added["guards"])] or node.body
                node.args.args = [a for a in node.args.args if (node.name, a.arg) not in added["args"]]
                names = {c for f, c in added["tries"] if f == node.name}
                if names:
                    for sub in ast.walk(node):
                        for field in ("body", "orelse"):
                            stmts = getattr(sub, field, None)
                            if isinstance(stmts, list):
                                setattr(sub, field, [T4Copy._try_call(st, names) or st for st in stmts])
            if isinstance(node, ast.Tuple):
                node.elts = [e for e in node.elts if not (isinstance(e, ast.Constant)
                                                          and e.value in added["tuple_items"])]
            if renames and isinstance(node, ast.Constant) and isinstance(node.value, str):
                node.value = renames.get(node.value, node.value)
        return ast.dump(tree, include_attributes=False)

    @staticmethod
    def _try_call(stmt, names):
        """The bare call statement of `try: <name>(...)` / `except OSError: ...` (IC_ADDED tries), else None."""
        if not isinstance(stmt, ast.Try) or len(stmt.body) != 1 or len(stmt.handlers) != 1 or stmt.orelse \
                or stmt.finalbody:
            return None
        call, h = stmt.body[0], stmt.handlers[0]
        if not (isinstance(call, ast.Expr) and isinstance(call.value, ast.Call)
                and isinstance(call.value.func, ast.Name) and call.value.func.id in names):
            return None
        if not (isinstance(h.type, ast.Name) and h.type.id == "OSError" and h.name is None):
            return None
        return call

    @staticmethod
    def _is_guard(stmt, names):
        if not names or not isinstance(stmt, ast.If):
            return False
        t = stmt.test
        return isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not) and isinstance(t.operand, ast.Call) \
            and isinstance(t.operand.func, ast.Name) and t.operand.func.id in names

    def rg_file(self, rel):
        p = os.path.join(RG_ACTION, rel)
        if not os.path.isfile(p):
            self.skipTest("../RepoScope/action is not present")
        b = read(p, "rb")
        if sha(b) != RG_SHA256[rel]:
            self.skipTest("RepoGrant's %s changed since %s" % (rel, RG_COMMIT[:7]))
        return b.decode("utf-8")

    def test_code_is_repogrants_but_for_the_names(self):
        files = [("wrapper/" + f, os.path.join(ACTION, "wrapper", f)) for f in KEY_FILES]
        for rel, ours_path in files:
            with self.subTest(rel):
                src_rg = self.rg_file(rel)
                ours = read(ours_path)
                name = os.path.basename(rel)
                added = IC_ADDED.get(name, NO_ADDITIONS) if rel.startswith("wrapper/") else NO_ADDITIONS
                ident = name == "licence_config.py"
                self.assertEqual(self.code_of(ours, RENAMED, added, ident), self.code_of(src_rg, None, NO_ADDITIONS,
                                                                                         ident), rel)
                self.assertIn(RG_COMMIT, ours)
                self.assertIn(RG_SHA256[rel], ours)
                dumped = self.code_of(ours).lower()
                self.assertNotIn("repogrant", dumped, rel)      # code and string constants, docstrings left out
                self.assertNotIn("flagparity", dumped, rel)

    def test_fake_server_provenance(self):
        """tests/polar_fake.py: still names where it came from and what it now follows; no RepoGrant names in code."""
        ours = read(os.path.join(TESTS, "polar_fake.py"))
        self.assertIn(RG_COMMIT, ours)
        self.assertIn(RG_SHA256["tests/polar_fake.py"], ours)
        self.assertIn("BUSINESS-PHASE2-10.md", ours)
        self.assertIn("sandbox-run.json", ours)
        dumped = self.code_of(ours).lower()
        self.assertNotIn("repogrant", dumped)
        self.assertNotIn("flagparity", dumped)

    def test_additions_are_exactly_the_listed_ones(self):
        for f, added in IC_ADDED.items():
            ours = ast.parse(read(os.path.join(ACTION, "wrapper", f)))
            defs = {n.name for n in ours.body if isinstance(n, ast.FunctionDef)}
            assigns = {t.id for n in ours.body if isinstance(n, ast.Assign) for t in n.targets
                       if isinstance(t, ast.Name)}
            self.assertLessEqual(added["defs"], defs, f)
            self.assertLessEqual(added["assigns"], assigns, f)
            funcs = {n.name: n for n in ours.body if isinstance(n, ast.FunctionDef)}
            for fn, arg in added["args"]:
                self.assertIn(arg, [a.arg for a in funcs[fn].args.args], (f, fn))
            guarded = {n.name for n in funcs.values() for s in n.body if T4Copy._is_guard(s, added["guards"])}
            if added["guards"]:
                self.assertEqual(guarded, {"run", "prepare"}, f)
            for fn, name in added["tries"]:   # the wrapped call is there, exactly once, in that function
                tries = [t for t in ast.walk(funcs[fn]) if T4Copy._try_call(t, {name})]
                self.assertEqual(len(tries), 1, (f, fn, name))
            p = os.path.join(RG_ACTION, "wrapper", f)
            if os.path.isfile(p):
                rg = ast.parse(read(p))
                self.assertFalse(added["defs"] & {n.name for n in rg.body if isinstance(n, ast.FunctionDef)}, f)
                self.assertFalse(added["assigns"] & {t.id for n in rg.body if isinstance(n, ast.Assign)
                                                     for t in n.targets if isinstance(t, ast.Name)}, f)
                self.assertNotIn("FREE_UNCONFIGURED", read(p))

    def test_names_and_numbers(self):
        self.assertEqual(LS.SCHEMA, "isocheck.licence-state/v1")
        self.assertEqual(LS.FILENAME, "licence.json")
        self.assertEqual(L.CACHE_SCHEMA, "isocheck.licence-cache/v1")
        self.assertEqual(L.CACHE_PREFIX, "isocheck-lic-v1-")
        self.assertEqual(L.CACHE_DIRNAME, "isocheck-licence-cache")
        self.assertEqual(polar.USER_AGENT, "isocheck-action")
        self.assertEqual(polar.PROVIDER, "polar")
        # §9.1 = FP design R-3: cache 24 h (positive and negative), grace 14 d, notice 30 d, 3 attempts, 30 s in all
        self.assertEqual(L.FRESH, _dt.timedelta(hours=24))
        self.assertEqual((LS.GRACE_DAYS, LS.NOTICE_DAYS), (14, 30))
        self.assertEqual((L.GRACE, L.NOTICE), (_dt.timedelta(days=14), _dt.timedelta(days=30)))
        self.assertEqual((LV.PER_REQUEST_TIMEOUT_S, LV.TOTAL_BUDGET_S, LV.MAX_ATTEMPTS), (10.0, 30.0, 3))
        self.assertEqual((LV.BACKOFF_S, LV.RETRY_AFTER_CAP_S, LV.RETRY_JITTER_S), ((1.0, 2.0, 4.0), 10.0, (0.0, 2.0)))
        self.assertEqual(LS.STATES, ("FREE_NO_KEY", "FREE_INVALID", "FREE_EXPIRED", "FREE_UNCONFIGURED",
                                     "PAID_CACHED", "PAID_VERIFIED", "PAID_EXPIRY_GRACE", "PAID_UNVERIFIED"))
        self.assertIn("FREE_UNCONFIGURED", LS.FREE_STATES)
        self.assertNotIn("FREE_UNCONFIGURED", LS.PAID_STATES)

    def test_identifiers_set_by_t11(self):
        """§12.2 step 5: organization_id and benefit_id are IsoCheck's own (two UUIDs, not the tests' or each other),
        set in licence_config.py only, with no [UNSET] mark left; the endpoint is production only."""
        ref = licence_config.provider_ref()
        self.assertEqual(ref, {"organization_id": licence_config.ORGANIZATION_ID,
                               "benefit_id": licence_config.BENEFIT_ID})
        uuid4ish = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"   # canonical: lower case
        for name in IDENTIFIERS:
            self.assertRegex(getattr(licence_config, name), uuid4ish, name)
        self.assertTrue(L.identifiers_set(**ref))
        self.assertNotEqual(ref["organization_id"], ref["benefit_id"])
        for test_id in (F.ORG, F.BENEFIT, F.OTHER_BENEFIT):
            self.assertNotIn(test_id, ref.values())
        self.assertEqual(licence_config.BASE_URL, "https://api.polar.sh")
        self.assertEqual(licence_config.adapter().base_url, polar.PRODUCTION)
        src = read(os.path.join(ACTION, "wrapper", "licence_config.py"))
        self.assertNotIn("[UNSET", src)
        for name in IDENTIFIERS:
            line = [ln for ln in src.splitlines() if ln.startswith(name + " =")]
            self.assertEqual(len(line), 1, name)
            self.assertIn('"%s"' % getattr(licence_config, name), line[0])
        for dp, dns, fns in os.walk(ACTION):   # the values are written in licence_config.py and nowhere else
            dns[:] = [d for d in dns if d not in ("__pycache__", ".git")]
            for f in fns:
                path = os.path.join(dp, f)
                if path == os.path.join(ACTION, "wrapper", "licence_config.py") or \
                        not f.endswith((".py", ".md", ".yml", ".yaml", ".json", ".txt", ".toml", ".cfg")):
                    continue
                text = read(path, "rb")
                for v in ref.values():
                    self.assertNotIn(v.encode(), text, os.path.relpath(path, ACTION))
        with open(os.path.join(ACTION, "action.yml"), encoding="utf-8") as fh:   # ("sandbox" is the product's
            self.assertNotIn("sandbox-api", fh.read().lower())                   # subject, so the host is checked)
        self.assertNotIn("polar.SANDBOX", src)

    def test_modules_print_nothing_and_read_no_environment(self):
        for f in KEY_FILES:
            src = read(os.path.join(ACTION, "wrapper", f))
            for bad in ("os.environ", "getenv", "print(", "logging", "sys.stdout", "sys.stderr", "traceback"):
                self.assertNotIn(bad, src, (f, bad))

    def test_fake_server_is_not_shipped(self):
        self.assertFalse(os.path.exists(os.path.join(ACTION, "wrapper", "polar_fake.py")))
        for f in os.listdir(os.path.join(ACTION, "wrapper")):
            if f.endswith(".py"):
                self.assertNotRegex(read(os.path.join(ACTION, "wrapper", f)), r"(import|from)\s+\S*polar_fake", f)


# ================================================================================================ C6: the adapter
class _AdapterBase(unittest.TestCase):
    KEY = F.key("c6")
    REF = {"organization_id": F.ORG, "benefit_id": F.BENEFIT}

    @classmethod
    def setUpClass(cls):
        F.RELEASE[0] = threading.Event()
        cls.fake = F.FakePolar()

    @classmethod
    def tearDownClass(cls):
        F.RELEASE[0].set()
        cls.fake.close()

    def call(self, scenario=None, key=None, ref=None, timeout_s=LV.PER_REQUEST_TIMEOUT_S, base=None):
        if scenario is not None:
            self.fake.scenario = scenario
        req = LV.Request(key if key is not None else self.KEY, self.REF if ref is None else ref, timeout_s)
        with captured() as text:
            res = LV.validate(req, polar.PolarAdapter(self.fake.base if base is None else base))
            printed = text()
        self.assertIsInstance(res, LV.Result)
        for blob in (repr(res), json.dumps(res.to_dict()), printed):
            for s in (self.KEY, F.EMAIL, F.CUSTOMER_NAME):
                self.assertNotIn(s, blob)
        return res


def G(**over):
    return F.granted(_AdapterBase.KEY, **over)


MAPPING = [  # (name, scenario, outcome, detail, expires_at, retry_after)  -- the recorded-response fixture
    ("200 documented, expires_at with microseconds Z", F.json_resp(200, G()), LV.VALID, "http_200",
     "2027-11-27T09:30:00Z", None),
    ("200 documented, expires_at null", F.json_resp(200, G(expires_at=None)), LV.VALID, "http_200", None, None),
    ("200 documented, expires_at +09:00", F.json_resp(200, G(expires_at="2027-11-27T09:00:00+09:00")), LV.VALID,
     "http_200", "2027-11-27T00:00:00Z", None),
    ("200 documented, benefit_id upper case", F.json_resp(200, G(benefit_id=F.BENEFIT.upper())), LV.VALID,
     "http_200", "2027-11-27T09:30:00Z", None),
    ("404 documented ResourceNotFound", F.json_resp(404, F.NOT_FOUND), LV.INVALID, "http_404", None, None),
    ("404 measured, another benefit", F.json_resp(404, F.NOT_FOR_BENEFIT), LV.INVALID, "http_404", None, None),
    ("404 measured, revoked or disabled", F.json_resp(404, F.NO_LONGER_ACTIVE), LV.INVALID, "http_404", None,
     None),
    ("404 HTML page", F.raw_resp(404, b"<html>Not Found</html>", "text/html"), LV.MISCONFIGURED,
     "http_404_unrecognised", None, None),
    ("404 empty body", F.raw_resp(404, b""), LV.MISCONFIGURED, "http_404_unrecognised", None, None),
    ("404 JSON, another error", F.json_resp(404, {"error": "NotFound", "detail": "x"}), LV.MISCONFIGURED,
     "http_404_unrecognised", None, None),
    ("404 JSON, error in lower case", F.json_resp(404, {"error": "resourcenotfound"}), LV.MISCONFIGURED,
     "http_404_unrecognised", None, None),
    ("404 JSON array", F.json_resp(404, [F.NOT_FOUND]), LV.MISCONFIGURED, "http_404_unrecognised", None, None),
    ("404 JSON without error", F.json_resp(404, {"detail": "Not Found"}), LV.MISCONFIGURED,
     "http_404_unrecognised", None, None),
    ("429 Retry-After: 2", F.json_resp(429, {"detail": "Too Many Requests"}, {"Retry-After": "2"}), LV.TRANSIENT,
     "http_429", None, 2.0),
    ("429 Retry-After HTTP-date (+3 s)", F.retry_after_date, LV.TRANSIENT, "http_429", None, 3.0),
    ("429 without Retry-After", F.json_resp(429, {"detail": "x"}), LV.TRANSIENT, "http_429", None, None),
    ("500", F.raw_resp(500, b"Internal Server Error", "text/plain"), LV.TRANSIENT, "http_5xx", None, None),
    ("502 HTML", F.raw_resp(502, b"<html>Bad Gateway</html>", "text/html"), LV.TRANSIENT, "http_5xx", None, None),
    ("503 with Retry-After", F.raw_resp(503, b"", headers={"Retry-After": "5"}), LV.TRANSIENT, "http_5xx", None,
     None),
    ("408", F.raw_resp(408, b""), LV.TRANSIENT, "http_408", None, None),
    ("422 (echoes the key)", F.json_resp(422, {"detail": [{"loc": ["body", "key"], "msg": "bad",
                                                            "input": _AdapterBase.KEY}]}),
     LV.MISCONFIGURED, "http_422", None, None),
    ("400", F.json_resp(400, {"error": "BadRequest"}), LV.MISCONFIGURED, "http_400", None, None),
    ("401", F.raw_resp(401, b""), LV.MISCONFIGURED, "http_4xx_other", None, None),
    ("201", F.json_resp(201, G()), LV.MISCONFIGURED, "http_2xx_other", None, None),
    ("200 HTML (not JSON)", F.raw_resp(200, b"<html>captive portal</html>", "text/html"), LV.TRANSIENT, "bad_json",
     None, None),
    ("200 empty body", F.raw_resp(200, b""), LV.TRANSIENT, "bad_json", None, None),
    ("200 truncated JSON", F.truncated(_AdapterBase.KEY), LV.TRANSIENT, "bad_json", None, None),
    ("200 larger than 1 MiB", F.too_large(polar.MAX_BODY_BYTES), LV.TRANSIENT, "body_too_large", None, None),
    ("connection closed without a response", F.close_silently, LV.TRANSIENT, "connection", None, None),
    ("garbage status line", F.garbage_status, LV.TRANSIENT, "bad_http", None, None),
]

SHAPE = [  # C6: answers whose shape is not the documented one -> MISCONFIGURED
    ("missing status", F.without(G(), "status"), "bad_schema"),
    ("missing benefit_id", F.without(G(), "benefit_id"), "bad_schema"),
    ("missing expires_at", F.without(G(), "expires_at"), "bad_schema"),
    ("benefit_id not a string (number)", G(benefit_id=12345), "bad_schema"),
    ("benefit_id null", G(benefit_id=None), "bad_schema"),
    ("benefit_id a list", G(benefit_id=[F.BENEFIT]), "bad_schema"),
    ("status a number", G(status=1), "unexpected_status"),
    ("status null", G(status=None), "unexpected_status"),
    ("status a list", G(status=["granted"]), "unexpected_status"),
    ("status revoked", G(status="revoked"), "unexpected_status"),
    ("status disabled", G(status="disabled"), "unexpected_status"),
    ("status Granted (case)", G(status="Granted"), "unexpected_status"),
    ("another benefit_id", G(benefit_id=F.OTHER_BENEFIT), "benefit_mismatch"),
    ("expires_at a number", G(expires_at=1830000000), "bad_expires_at"),
    ("expires_at an object", G(expires_at={"t": "2027-01-01T00:00:00Z"}), "bad_expires_at"),
    ("expires_at without offset", G(expires_at="2027-11-27T00:00:00"), "bad_expires_at"),
    ("expires_at date only", G(expires_at="2027-11-27"), "bad_expires_at"),
    ("expires_at 2027-02-30", G(expires_at="2027-02-30T00:00:00Z"), "bad_expires_at"),
    ("body a list", [G()], "bad_schema"),
    ("body a string", "granted", "bad_schema"),
    ("body a number", 200, "bad_schema"),
    ("body null", None, "bad_schema"),
]


class RecordingDict(dict):
    """Records which keys the adapter reads; anything that would read all of them is recorded as '*'."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.read = []

    def __getitem__(self, k):
        self.read.append(k)
        return super().__getitem__(k)

    def get(self, k, default=None):
        self.read.append(k)
        return super().get(k, default)

    def __contains__(self, k):
        self.read.append(k)
        return super().__contains__(k)

    def _all(self, name):
        def f(*a, **kw):
            self.read.append("*")
            return getattr(super(RecordingDict, self), name)(*a, **kw)
        return f

    def keys(self):
        return self._all("keys")()

    def items(self):
        return self._all("items")()

    def values(self):
        return self._all("values")()

    def __iter__(self):
        self.read.append("*")
        return super().__iter__()


@contextlib.contextmanager
def recording_json(seen):
    orig = polar._json

    def recording(body):
        ok, doc = orig(body)
        if ok and isinstance(doc, dict):
            doc = RecordingDict(doc)
            seen.append(doc)
        return ok, doc
    polar._json = recording
    try:
        yield
    finally:
        polar._json = orig


class C6Adapter(_AdapterBase):
    """§9.1 (= RG R-12): no Polar-Version; send key / organization_id / benefit_id only; read status / benefit_id /
    expires_at only; the documented 404 only is INVALID."""

    def test_no_polar_version_header_and_only_three_body_fields(self):
        os.environ["GITHUB_REPOSITORY"] = "acme-c6/secret-repo"
        try:
            res = self.call(F.json_resp(200, G()))
        finally:
            del os.environ["GITHUB_REPOSITORY"]
        self.assertEqual(res.outcome, LV.VALID)
        r = self.fake.requests[-1]
        self.assertEqual((r["method"], r["path"]), ("POST", F.PATH))
        hdrs = r["headers"]
        self.assertNotIn("polar-version", hdrs)
        self.assertFalse(any("version" in h for h in hdrs), hdrs)
        self.assertEqual(set(hdrs), {"host", "accept-encoding", "content-length", "content-type", "accept",
                                     "user-agent"})
        self.assertEqual(hdrs["user-agent"], "isocheck-action")
        self.assertNotIn("authorization", hdrs)
        self.assertEqual(json.loads(r["body"]), {"key": self.KEY, "organization_id": F.ORG, "benefit_id": F.BENEFIT})
        self.assertNotIn("secret-repo", json.dumps(hdrs) + r["body"].decode())
        self.assertNotRegex(read(polar.__file__).lower(), r"[\"']polar-version[\"']")

    def test_200_reads_status_benefit_id_expires_at_only(self):
        seen = []
        bodies = [G(), G(expires_at=None), F.without(G(), "status"), G(status="revoked"),
                  G(benefit_id=F.OTHER_BENEFIT), G(expires_at="tomorrow")]
        with recording_json(seen):
            for b in bodies:
                self.call(F.json_resp(200, b))
        self.assertEqual(len(seen), len(bodies))
        for doc in seen:
            self.assertTrue(set(doc.read) <= {"status", "benefit_id", "expires_at"}, doc.read)
            self.assertNotIn("*", doc.read)
        three = {k: G()[k] for k in ("status", "benefit_id", "expires_at")}
        self.assertEqual(self.call(F.json_resp(200, three)).to_dict(), self.call(F.json_resp(200, G())).to_dict())
        junk = {k: (None if i % 3 == 0 else [i] if i % 3 == 1 else {"x": k}) for i, k in enumerate(G())}
        junk.update(three)
        self.assertEqual(self.call(F.json_resp(200, junk)).outcome, LV.VALID)
        self.assertEqual(self.call(F.json_resp(200, F.without(F.without(G(), "user_id"), "user"))).outcome,
                         LV.VALID)

    def test_404_reads_error_only(self):
        seen = []
        with recording_json(seen):
            self.assertEqual(self.call(F.json_resp(404, dict(F.NOT_FOUND, key=self.KEY))).outcome, LV.INVALID)
        self.assertEqual(seen[0].read, ["error"])

    def test_wrong_shape_is_misconfigured(self):
        for name, body, detail in SHAPE:
            with self.subTest(name):
                res = self.call(F.json_resp(200, body))
                self.assertEqual((res.outcome, res.detail), (LV.MISCONFIGURED, detail))
                self.assertIsNone(res.expires_at)

    def test_mapping_table(self):
        rows = []
        for name, scenario, outcome, detail, exp, ra in MAPPING:
            with self.subTest(name):
                before = len(self.fake.requests)
                res = self.call(scenario)
                self.assertEqual(len(self.fake.requests), before + 1, "exactly one request, no retry")
                self.assertEqual((res.outcome, res.detail), (outcome, detail))
                self.assertEqual(res.expires_at, exp)
                if ra is None:
                    self.assertIsNone(res.retry_after_s)
                else:
                    self.assertAlmostEqual(res.retry_after_s, ra, delta=1.0)
                rows.append((name, res.outcome))
        self.assertEqual([n for n, o in rows if o == LV.INVALID], ["404 documented ResourceNotFound",
                                                                   "404 measured, another benefit",
                                                                   "404 measured, revoked or disabled"])

    def test_redirect_not_followed(self):
        other = F.FakePolar()
        try:
            other.scenario = F.json_resp(200, G())
            for code in (301, 302, 303, 307, 308):
                with self.subTest(code=code):
                    res = self.call(F.redirect_to(other.base, code))
                    self.assertEqual((res.outcome, res.detail), (LV.MISCONFIGURED, "http_3xx"))
            self.assertEqual(other.requests, [], "the key must not be sent to a redirect target")
        finally:
            other.close()

    def test_transport_failures(self):
        t0 = time.monotonic()
        res = self.call(F.hang, timeout_s=1.0)
        self.assertEqual((res.outcome, res.detail), (LV.TRANSIENT, "timeout"))
        self.assertLess(time.monotonic() - t0, 1.8)
        t0 = time.monotonic()
        res = self.call(F.slow_drip, timeout_s=1.0)
        self.assertEqual((res.outcome, res.detail), (LV.TRANSIENT, "timeout"))
        self.assertLess(time.monotonic() - t0, 1.8)
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        self.assertEqual(self.call(base="http://127.0.0.1:%d" % port).detail, "connection")
        res = self.call(F.json_resp(200, G()), base="https://127.0.0.1:%d" % self.fake.port, timeout_s=3)
        self.assertEqual((res.outcome, res.detail), (LV.TRANSIENT, "tls"))

    def test_bad_configuration_sends_nothing(self):
        bad = [({"ref": {}}, "config_organization_id"),
               ({"ref": {"organization_id": None, "benefit_id": None}}, "config_organization_id"),
               ({"ref": {"organization_id": F.ORG}}, "config_benefit_id"),
               ({"ref": {"organization_id": F.ORG, "benefit_id": ""}}, "config_benefit_id"),
               ({"key": ""}, "config_key"), ({"timeout_s": 0}, "config_timeout"),
               ({"base": "https://example.com"}, "config_base_url"), ({"base": "http://api.polar.sh"}, "config_base_url")]
        self.fake.scenario = F.json_resp(200, G())
        before, blocked = len(self.fake.requests), len(_guard["blocked"])
        for kw, detail in bad:
            with self.subTest(kw=repr(kw)):
                res = self.call(**kw)
                self.assertEqual((res.outcome, res.detail), (LV.MISCONFIGURED, detail))
        self.assertEqual(len(self.fake.requests), before)
        self.assertEqual(len(_guard["blocked"]), blocked)

    def test_production_endpoint_is_never_contacted(self):
        before = len(_guard["blocked"])
        res = LV.validate(LV.Request(self.KEY, self.REF, 5), polar.PolarAdapter())
        self.assertEqual((res.outcome, res.detail), (LV.TRANSIENT, "dns"))
        self.assertEqual(_guard["blocked"][before:], [("api.polar.sh", 443)])

    def test_request_and_result_never_show_the_key(self):
        req = LV.Request(self.KEY, self.REF)
        for blob in (repr(req), str(req), "{}".format(req)):
            self.assertNotIn(self.KEY, blob)
        with self.assertRaises(TypeError):
            pickle.dumps(req)

        class Boom(object):
            provider = "polar"

            def validate(self, r):
                raise RuntimeError("leaky " + r.key)
        res = LV.validate(req, Boom())
        self.assertEqual((res.outcome, res.detail), (LV.MISCONFIGURED, "internal"))
        self.assertNotIn(self.KEY, repr(res))

    def test_measured_429_shape(self):
        """FP J-78 (RG test_fp_j78 FpJ78Adapter): Polar's 429 (empty body, Retry-After 60) is TRANSIENT / 60 s."""
        self.fake.scenario = None
        k = F.key("j78-adapter")
        self.fake.behaviours[k] = ("lockout", 60)
        ref = {"organization_id": F.ORG, "benefit_id": F.BENEFIT}
        res = LV.validate(LV.Request(k, ref, 5.0), polar.PolarAdapter(self.fake.base))
        self.assertEqual((res.outcome, res.detail), (LV.TRANSIENT, "http_429"))
        self.assertAlmostEqual(res.retry_after_s, 60.0, delta=1.0)
        self.assertNotIn(k, repr(res))


# ================================================================================================ the state machine
class FakeClock(object):
    def __init__(self, now=T0):
        self.t, self.m, self.sleeps = now, 1000.0, []

    def now(self):
        return self.t

    def monotonic(self):
        return self.m

    def sleep(self, s):
        self.sleeps.append(s)
        self.advance(s)

    def advance(self, s):
        self.m += s
        self.t += _dt.timedelta(seconds=s)


class FixedRng(object):
    def __init__(self, value):
        self.value = value

    def uniform(self, a, b):
        return min(max(self.value, a), b)


class Script(object):
    def __init__(self, clock, results, cost=0.1):
        self.clock, self.results, self.cost, self.timeouts = clock, list(results), cost, []

    def __call__(self, timeout_s):
        self.timeouts.append(timeout_s)
        r = self.results.pop(0)
        self.clock.advance(timeout_s if r.detail == "timeout" else min(self.cost, timeout_s))
        return r


def R(outcome, detail, expires_at=None, retry_after_s=None):
    return LV.Result(outcome, "polar", detail, expires_at, retry_after_s)


def r429(ra):
    return R(LV.TRANSIENT, "http_429", retry_after_s=ra)


VALID_FAR = R(LV.VALID, "http_200", "2027-11-27T00:00:00Z")
INVALID = R(LV.INVALID, "http_404")
T5XX = R(LV.TRANSIENT, "http_5xx")
TIMEOUT = R(LV.TRANSIENT, "timeout")
MISCONF = R(LV.MISCONFIGURED, "bad_schema")
UKEY = "unit-test-key-not-a-secret"
KH = L.key_hash("polar", F.ORG, UKEY)
REF = {"organization_id": F.ORG, "benefit_id": F.BENEFIT}


def rec(state, outcome, checked, last_valid, expires):
    f = lambda t: t if (t is None or isinstance(t, str)) else L.fmt(t)  # noqa: E731
    return {"schema": L.CACHE_SCHEMA, "key_hash": KH, "provider": "polar", "state": state, "outcome": outcome,
            "checked_at": f(checked), "last_valid_at": f(last_valid), "expires_at": f(expires)}


def decide(record, results, now=T0, rng=None):
    clock = FakeClock(now)
    script = Script(clock, results)
    return L.decide(UKEY, record, script, clock, rng or FixedRng(0.0), "polar", F.ORG), script, clock


class T5StateMachine(unittest.TestCase):
    """The 9 rows of FP design §2.5 with their boundaries, on a fake clock (unchanged from RepoGrant)."""

    def check(self, d, state, row_no, saved, n_calls, script):
        self.assertEqual((d.doc["state"], d.row), (state, row_no))
        self.assertEqual(d.record is not None, saved)
        self.assertEqual(len(script.timeouts), n_calls)
        LS.validate(d.doc)
        if d.record:
            self.assertEqual(d.record["schema"], "isocheck.licence-cache/v1")
            self.assertIsNotNone(L.validate_record(d.record, KH, "polar"))

    def test_key_and_cache_key(self):
        for raw in (UKEY, UKEY + "\n", UKEY + "\r\n", "  " + UKEY + "\t"):
            self.assertEqual(L.normalise_key(raw), UKEY)
        for raw in ("", " ", "\n", None):
            self.assertEqual(L.decide(L.normalise_key(raw), None, None, FakeClock()).doc, LS.free_no_key())
        primary, prefix = L.cache_keys(KH, T0)
        self.assertEqual(prefix, "isocheck-lic-v1-%s-" % KH[:32])
        self.assertEqual(primary, prefix + "20261205")
        self.assertNotIn(UKEY, primary)
        self.assertEqual(KH, hashlib.sha256(("polar\0%s\0%s" % (F.ORG, UKEY)).encode()).hexdigest())
        # the FlagParity, RepoGrant and IsoCheck prefixes cannot collide in one repository's cache
        self.assertFalse(primary.startswith(("flagparity-", "repogrant-")))

    def test_rows_1_to_4(self):
        s = Script(FakeClock(), [])
        d = L.decide("", None, s, FakeClock())
        self.assertEqual((d.row, d.doc["state"], s.timeouts), (1, "FREE_NO_KEY", []))
        d, s, _ = decide(rec("PAID_VERIFIED", "VALID", T0 - 23 * HR, T0 - 23 * HR, "2027-11-27T00:00:00Z"), [])
        self.check(d, "PAID_CACHED", 2, False, 0, s)
        for lv in (T0 - 24 * HR, T0 + HR):
            d, s, _ = decide(rec("PAID_VERIFIED", "VALID", lv, lv, "2027-11-27T00:00:00Z"), [VALID_FAR])
            self.check(d, "PAID_VERIFIED", 4, True, 1, s)
        d, s, _ = decide(rec("FREE_INVALID", "INVALID", T0 - 23 * HR, None, None), [VALID_FAR])
        self.check(d, "FREE_INVALID", 3, False, 0, s)
        d, s, _ = decide(rec("FREE_EXPIRED", "INVALID", T0 - HR, T0 - 40 * D, T0 - 20 * D), [])
        self.check(d, "FREE_EXPIRED", 3, False, 0, s)
        d, s, _ = decide(rec("PAID_EXPIRY_GRACE", "INVALID", T0 - HR, T0 - 20 * D, T0 - 14 * D), [])
        self.check(d, "FREE_EXPIRED", 3, False, 0, s)
        for exp in ("2027-11-27T00:00:00Z", None):
            d, s, _ = decide(None, [R(LV.VALID, "http_200", exp)])
            self.check(d, "PAID_VERIFIED", 4, True, 1, s)

    def test_rows_5_to_9(self):
        for exp, state in ((T0, "PAID_EXPIRY_GRACE"), (T0 - 14 * D + _dt.timedelta(seconds=1), "PAID_EXPIRY_GRACE"),
                           (T0 - 14 * D, "FREE_EXPIRED")):
            d, s, _ = decide(None, [R(LV.VALID, "http_200", L.fmt(exp))])
            self.check(d, state, 5, True, 1, s)
        d, s, _ = decide(rec("PAID_VERIFIED", "VALID", T0 - 5 * D, T0 - 5 * D, T0 - 3 * D), [INVALID])
        self.check(d, "PAID_EXPIRY_GRACE", 5, True, 1, s)
        d, s, _ = decide(None, [INVALID])
        self.check(d, "FREE_INVALID", 6, True, 1, s)
        stale = lambda exp: rec("PAID_VERIFIED", "VALID", T0 - 30 * D, T0 - 30 * D, exp)  # noqa: E731
        for res, n, cause in ((T5XX, 3, "no_answer"), (MISCONF, 1, "action_side")):
            d, s, _ = decide(stale(T0 - 14 * D), [res] * n)
            self.check(d, "FREE_EXPIRED", 7, False, n, s)
            d, s, _ = decide(stale(T0), [res] * n)
            self.check(d, "PAID_EXPIRY_GRACE", 8, False, n, s)
            for record in (None, stale(T0 + D), stale(None)):
                d, s, _ = decide(record, [res] * n)
                self.check(d, "PAID_UNVERIFIED", 9, False, n, s)
                self.assertEqual(d.doc["unverified_cause"], cause)

    def test_foreign_or_bad_records_are_ignored(self):
        other = dict(rec("PAID_VERIFIED", "VALID", T0 - HR, T0 - HR, None), key_hash="0" * 64)
        d, s, _ = decide(other, [INVALID])
        self.check(d, "FREE_INVALID", 6, True, 1, s)
        good = rec("PAID_VERIFIED", "VALID", T0 - HR, T0 - HR, None)
        for b in (dict(good, schema="repogrant.licence-cache/v1"), dict(good, schema="flagparity.licence-cache/v1"),
                  dict(good, provider="dodo"), dict(good, extra=1), dict(good, state="PAID_CACHED"),
                  dict(good, state="FREE_UNCONFIGURED"), dict(good, last_valid_at=None), [], None):
            self.assertIsNone(L.validate_record(b, KH, "polar"), b)

    def test_notice(self):
        for delta, want in ((30 * D, 30), (30 * D + _dt.timedelta(seconds=1), None), (10 * D + 12 * HR, 10), (HR, 0)):
            d, _, _ = decide(None, [R(LV.VALID, "http_200", L.fmt(T0 + delta))])
            self.assertEqual(d.doc["expiry_notice_days"], want, delta)


class T5Retries(unittest.TestCase):
    """FP design §2.3 / R-3: at most 3 requests, 30 s in all; 429 and 5xx are retried, then fail-open; FP J-78."""

    def run_script(self, results, rng=None, cost=0.1):
        clock = FakeClock()
        script = Script(clock, results, cost)
        start = clock.monotonic()
        res, attempts = L.verify_with_retries(script, clock, rng or FixedRng(0.0))
        return res, script, clock, clock.monotonic() - start, attempts

    def test_backoff_and_429(self):
        res, s, c, spent, _ = self.run_script([TIMEOUT] * 3)
        self.assertEqual((s.timeouts, c.sleeps), ([10.0, 10.0, 7.0], [1.0, 2.0]))
        self.assertAlmostEqual(spent, 30.0)
        res, s, c, _, _ = self.run_script([T5XX, T5XX, VALID_FAR])
        self.assertEqual((res, c.sleeps), (VALID_FAR, [1.0, 2.0]))
        res, s, c, _, _ = self.run_script([r429(20.0), VALID_FAR], FixedRng(2.0))
        self.assertEqual(c.sleeps, [12.0])                 # min(20, 10) + 2
        res, s, c, _, _ = self.run_script([r429(100.0), VALID_FAR], FixedRng(2.0))
        self.assertEqual((c.sleeps, len(s.timeouts)), ([], 1))  # J-78: longer than the budget left -> stop
        for r in (VALID_FAR, INVALID, MISCONF):
            res, s, c, _, _ = self.run_script([r])
            self.assertEqual((len(s.timeouts), c.sleeps), (1, []))

    def test_never_more_than_three_or_thirty(self):
        rnd = random.Random(20261205)
        for _ in range(300):
            results = [rnd.choice([TIMEOUT, T5XX, r429(rnd.choice([None, 0.0, 5.0, 60.0]))]) for _ in range(3)]
            res, s, c, spent, _ = self.run_script(results, FixedRng(rnd.uniform(0, 2)), cost=rnd.uniform(0, 9))
            self.assertLessEqual(len(s.timeouts), 3)
            self.assertLessEqual(spent, 30.0 + 1e-9)

    def test_j78_lockout_on_first_attempt_stops_at_once(self):
        for ra in (60.0, 58.0, 30.0, 29.95):
            with self.subTest(retry_after=ra):
                res, s, c, spent, attempts = self.run_script([r429(ra), VALID_FAR], FixedRng(2.0))
                self.assertEqual((res.outcome, res.detail), (LV.TRANSIENT, "http_429"))
                self.assertEqual((len(s.timeouts), c.sleeps), (1, []))
                self.assertEqual([a[0] for a in attempts], ["http_429"])
                self.assertAlmostEqual(spent, 0.1)

    def test_j78_retry_after_within_the_budget_is_still_followed(self):
        for ra, want in ((29.85, 12.0), (20.0, 12.0), (10.0, 12.0), (3.0, 5.0), (0.0, 2.0)):
            with self.subTest(retry_after=ra):
                res, s, c, _, _ = self.run_script([r429(ra), VALID_FAR], FixedRng(2.0))
                self.assertEqual((res, c.sleeps), (VALID_FAR, [want]))

    def test_j78_compared_with_the_time_left_at_that_attempt(self):
        res, s, c, _, attempts = self.run_script([T5XX, r429(29.0), VALID_FAR], FixedRng(0.0))
        self.assertEqual(([a[0] for a in attempts], c.sleeps), (["http_5xx", "http_429"], [1.0]))
        self.assertEqual((res.outcome, res.detail), (LV.TRANSIENT, "http_429"))
        res, s, c, _, attempts = self.run_script([T5XX, r429(28.0), VALID_FAR], FixedRng(0.0))
        self.assertEqual((res, c.sleeps), (VALID_FAR, [1.0, 10.0]))

    def test_j78_state_is_unchanged_paid_unverified(self):
        d, s, c = decide(None, [r429(60.0), VALID_FAR])
        self.assertEqual((d.doc["state"], d.row, d.record), ("PAID_UNVERIFIED", 9, None))
        self.assertEqual(d.doc["unverified_cause"], "no_answer")
        self.assertEqual((len(s.timeouts), c.sleeps), (1, []))


# ================================================================================================ §9.1 FREE_UNCONFIGURED
class Boom(object):
    """An adapter that fails the test if it is ever asked to verify."""
    provider = "polar"

    def __init__(self):
        self.calls = 0

    def validate(self, req):
        self.calls += 1
        raise AssertionError("the adapter was called")


UNSET_REFS = [  # (name, provider_ref): anything but two UUID strings counts as unset
    ("licence_config with the identifiers unset (both None)", None),
    ("both None", {"organization_id": None, "benefit_id": None}),
    ("empty dict", {}),
    ("organization only", {"organization_id": F.ORG, "benefit_id": None}),
    ("benefit only", {"organization_id": None, "benefit_id": F.BENEFIT}),
    ("empty strings", {"organization_id": "", "benefit_id": ""}),
    ("benefit empty", {"organization_id": F.ORG, "benefit_id": ""}),
    ("placeholders", {"organization_id": "[UNSET: T-11]", "benefit_id": "[UNSET: T-11]"}),
    ("organization not a UUID", {"organization_id": "acme", "benefit_id": F.BENEFIT}),
    ("benefit with spaces", {"organization_id": F.ORG, "benefit_id": " %s " % F.BENEFIT}),
    ("numbers", {"organization_id": 1, "benefit_id": 2}),
]
KEYS = ["", " ", "\n", UKEY, UKEY + "\r\n", "x" * 5000]   # with and without a key (§9.1: whatever the key)


class FreeUnconfigured(unittest.TestCase):
    """§9.1: identifiers unset -> FREE_UNCONFIGURED, free, no request, no cache, with or without a key. RepoGrant's
    pre-T-11 behaviour (RG J-37 / FP J-55: unset + any key -> PAID_UNVERIFIED) must not come back. Since T-11 the
    shipped identifiers are set, so every test here unsets them in memory first (unset_identifiers)."""

    def setUp(self):
        p = unset_identifiers()
        p.start()
        self.addCleanup(p.stop)

    @classmethod
    def setUpClass(cls):
        F.RELEASE[0] = threading.Event()
        cls.fake = F.FakePolar()
        cls.fake.scenario = lambda h: F.send(h, 200, F.granted("echo"))   # would open paid if it were ever asked

    @classmethod
    def tearDownClass(cls):
        cls.fake.close()

    def ref_of(self, ref):
        return licence_config.provider_ref() if ref is None else ref

    def assert_unconfigured(self, doc, save):
        self.assertEqual(doc, LS.free_unconfigured())
        self.assertEqual(LS.validate(doc), doc)
        self.assertEqual((doc["state"], LS.mode(doc), save), ("FREE_UNCONFIGURED", "free", False))
        self.assertIsNone(doc["key_hash_prefix"])

    def test_identifiers_set_only_for_two_uuids(self):
        self.assertTrue(L.identifiers_set(F.ORG, F.BENEFIT))
        self.assertTrue(L.identifiers_set(F.ORG.upper(), F.BENEFIT))
        for name, ref in UNSET_REFS:
            ref = self.ref_of(ref)
            self.assertFalse(L.identifiers_set(ref.get("organization_id"), ref.get("benefit_id")), name)

    def test_shipped_build_any_key_is_free_and_sends_nothing(self):
        """The shipped licence_config (Polar production) with the identifiers None: nothing resolves, nothing is
        sent."""
        before = len(_guard["blocked"])
        for raw in KEYS:
            with self.subTest(key_len=len(raw)):
                d = tmpdir()
                with captured() as text:
                    doc, save = L.run(raw, d, "", licence_config.adapter(), licence_config.provider_ref(),
                                      FakeClock(), FixedRng(0))
                    printed = text()
                self.assert_unconfigured(doc, save)
                self.assertEqual(os.listdir(d), [])
                self.assertEqual(printed, "")
        self.assertEqual(_guard["blocked"][before:], [])

    def test_unset_refs_never_reach_the_server(self):
        """Even with the adapter pointed at a server that would answer 200 granted for any key."""
        before = len(self.fake.requests)
        adapter = polar.PolarAdapter(self.fake.base)
        for name, ref in UNSET_REFS:
            for raw in KEYS:
                with self.subTest(name, key_len=len(raw)):
                    doc, save = L.run(raw, tmpdir(), "", adapter, self.ref_of(ref), FakeClock(), FixedRng(0))
                    self.assert_unconfigured(doc, save)
        self.assertEqual(len(self.fake.requests), before)

    def test_adapter_is_not_called(self):
        for name, ref in UNSET_REFS:
            boom = Boom()
            doc, save = L.run(UKEY, tmpdir(), "", boom, self.ref_of(ref), FakeClock(), FixedRng(0))
            self.assert_unconfigured(doc, save)
            self.assertEqual(boom.calls, 0, name)

    def test_cache_is_neither_read_nor_written(self):
        """A paid cache record for this key (as a configured build would have left it) does not open paid."""
        d = tmpdir()
        kh = L.key_hash("polar", None, UKEY)
        record = dict(rec("PAID_VERIFIED", "VALID", T0 - HR, T0 - HR, "2027-11-27T00:00:00Z"), key_hash=kh)
        L.write_record(d, record)
        before = read(os.path.join(d, L.RECORD_NAME), "rb")
        for cache_hit in ("", "true", "false"):
            doc, save = L.run(UKEY, d, cache_hit, Boom(), {"organization_id": None, "benefit_id": None},
                              FakeClock(), FixedRng(0))
            self.assert_unconfigured(doc, save)
        self.assertEqual(sorted(os.listdir(d)), [L.RECORD_NAME])
        self.assertEqual(read(os.path.join(d, L.RECORD_NAME), "rb"), before)

    def test_prepare_skips_the_cache_steps(self):
        for name, ref in UNSET_REFS:
            ref = self.ref_of(ref)
            rt = tmpdir()
            out = L.prepare(UKEY, rt, FakeClock(), "polar", ref.get("organization_id"), ref.get("benefit_id"))
            self.assertEqual(out, {"cache-key": "", "cache-restore-prefix": "", "cache-path": ""}, name)
            self.assertEqual(os.listdir(rt), [], name)
        rt = tmpdir()
        out = L.prepare(UKEY, rt, FakeClock(), "polar", F.ORG, F.BENEFIT)    # configured: RepoGrant's behaviour
        self.assertEqual(out["cache-key"], "isocheck-lic-v1-%s-20261205" % KH[:32])
        self.assertEqual(out["cache-path"], os.path.join(rt, "isocheck-licence-cache"))
        self.assertEqual(L.prepare("", rt, FakeClock(), "polar", F.ORG, F.BENEFIT)["cache-key"], "")

    def test_failures_cannot_open_paid_when_unset(self):
        """The J-37 shape: unset identifiers and a server that cannot be reached / answers 5xx / 429 / 422."""
        adapter = polar.PolarAdapter(self.fake.base)
        for scenario in (F.raw_resp(503, b""), F.json_resp(429, {}, {"Retry-After": "1"}), F.json_resp(422, {}),
                         F.close_silently):
            self.fake.scenario = scenario
            doc, save = L.run(UKEY, tmpdir(), "", adapter, {"organization_id": None, "benefit_id": None},
                              FakeClock(), FixedRng(0))
            self.assert_unconfigured(doc, save)
        self.fake.scenario = lambda h: F.send(h, 200, F.granted("echo"))

    def test_configured_build_is_repogrants(self):
        """Contrast: with test identifiers set, the same server opens paid, and a 503 is still fail-open (§9.2)."""
        adapter = polar.PolarAdapter(self.fake.base)
        self.fake.scenario = lambda h: F.send(h, 200, F.granted(UKEY))
        doc, save = L.run(UKEY, tmpdir(), "", adapter, REF, L.SystemClock(), FixedRng(0))
        self.assertEqual((doc["state"], save), ("PAID_VERIFIED", True))
        self.fake.scenario = F.raw_resp(503, b"")
        doc, save = L.run(UKEY, tmpdir(), "", adapter, REF, FakeClock(), FixedRng(0))
        self.assertEqual((doc["state"], doc["unverified_cause"], save), ("PAID_UNVERIFIED", "no_answer", False))
        self.fake.scenario = lambda h: F.send(h, 200, F.granted("echo"))


# ================================================================================================ fields and leaks
class FieldsAndLeaks(unittest.TestCase):
    """§9.1 / FP §2.7: through the whole licence step (configured with test identifiers, fake server): the request
    carries key / organization_id / benefit_id only and no Polar-Version; the key, the customer's e-mail, name and
    id, and the response body appear in no log, cache record, cache key or path, licence.json, or Result."""

    PII = (F.EMAIL, F.CUSTOMER_NAME, "7e6d5c4b-3a2f-4e1d-9c0b-a1b2c3d4e5f6", "5d1c0f9e-2a3b-4c5d-8e7f-0a1b2c3d4e5f",
           "8f7e6d5c-4b3a-4f2e-8d1c-0b9a8f7e6d5c", "avatar.example", "Customer", "billing_address", "display_key")

    @classmethod
    def setUpClass(cls):
        F.RELEASE[0] = threading.Event()
        cls.fake = F.FakePolar()

    @classmethod
    def tearDownClass(cls):
        cls.fake.close()

    def step(self, name, behaviour):
        """The licence step as T-5 will run it: prepare, run, licence.json. Returns what came out."""
        k = F.key(name)
        raw = "  %s\r\n" % k                      # J-51: the secret as pasted, with whitespace
        self.fake.behaviours[k] = behaviour
        rt, work = tmpdir(), tmpdir()
        with captured() as text:
            prep = L.prepare(raw, rt, L.SystemClock(), licence_config.PROVIDER, REF["organization_id"],
                             REF["benefit_id"])
            doc, save = L.run(raw, prep["cache-path"], "", polar.PolarAdapter(self.fake.base), REF,
                              L.SystemClock(), FixedRng(0))
            with open(os.path.join(work, LS.FILENAME), "w", encoding="utf-8") as fh:
                json.dump(LS.validate(doc), fh, sort_keys=True)
            printed = text()
        files = {}
        for top in (rt, work):
            for dp, dns, fns in os.walk(top):
                for n in dns + fns:
                    files[os.path.join(dp, n)] = read(os.path.join(dp, n), "rb") if n in fns else b""
        return k, prep, doc, save, printed, files

    def assert_clean(self, k, prep, doc, printed, files):
        blobs = [json.dumps(prep), json.dumps(doc), printed] + [p for p in files] + \
            [b.decode("utf-8", "replace") for b in files.values()]
        for blob in blobs:
            self.assertNotIn(k, blob)
            self.assertNotIn(F.SENTINEL, blob)
            for s in self.PII:
                self.assertNotIn(s, blob)
        self.assertEqual(printed, "")
        self.assertEqual(set(doc), set(LS.FIELDS))

    def test_paid_verified(self):
        k, prep, doc, save, printed, files = self.step("leak-200", ("200", "2027-11-27T00:00:00Z"))
        self.assertEqual((doc["state"], save), ("PAID_VERIFIED", True))
        self.assertEqual(doc["key_hash_prefix"], L.key_hash("polar", F.ORG, k)[:8])
        self.assert_clean(k, prep, doc, printed, files)
        recs = [json.loads(b) for p, b in files.items() if p.endswith(L.RECORD_NAME)]
        self.assertEqual(len(recs), 1)
        self.assertEqual(set(recs[0]), {"schema", "key_hash", "provider", "state", "outcome", "checked_at",
                                        "last_valid_at", "expires_at"})
        self.assertEqual(recs[0]["schema"], "isocheck.licence-cache/v1")
        sent = [r for r in self.fake.requests if r.get("key") == k]
        self.assertEqual(len(sent), 1)
        self.assertEqual(set(json.loads(sent[0]["body"])), {"key", "organization_id", "benefit_id"})
        self.assertNotIn("polar-version", sent[0]["headers"])

    def test_other_answers(self):
        for name, behaviour, state in (("leak-404", ("404",), "FREE_INVALID"),
                                       ("leak-422", ("status", 422), "PAID_UNVERIFIED"),
                                       ("leak-503", ("status", 503), "PAID_UNVERIFIED"),
                                       ("leak-429", ("lockout", 60), "PAID_UNVERIFIED")):
            with self.subTest(name):
                k, prep, doc, save, printed, files = self.step(name, behaviour)
                self.assertEqual(doc["state"], state)
                self.assert_clean(k, prep, doc, printed, files)

    def test_unconfigured_leaves_no_trace(self):
        k = F.key("leak-unconfigured")
        rt, work = tmpdir(), tmpdir()
        with unset_identifiers(), captured() as text:
            prep = L.prepare(k, rt, L.SystemClock(), "polar", None, None)
            doc, save = L.run(k, prep["cache-path"], "", licence_config.adapter(), licence_config.provider_ref())
            with open(os.path.join(work, LS.FILENAME), "w", encoding="utf-8") as fh:
                json.dump(doc, fh, sort_keys=True)
            printed = text()
        self.assertEqual(doc["state"], "FREE_UNCONFIGURED")
        self.assertEqual(os.listdir(rt), [])
        self.assertNotIn(k, read(os.path.join(work, LS.FILENAME)) + json.dumps(prep) + printed)


# ================================================================================ T-10's record (§12.2 step 6)
class T10Record(unittest.TestCase):
    """§12.2 step 6, its end condition: the responses recorded in Polar's sandbox (T-10,
    reports/business-phase2-10/sandbox-run.json; field names, types and the 404 texts only, no key or value) are in
    the fake server, and the adapter gives the measured outcome on them. Skipped where the development repository's
    reports are not present (the Action repository on its own)."""

    @classmethod
    def setUpClass(cls):
        cls.record = None
        if os.path.isfile(T10_RECORD):
            with open(T10_RECORD, encoding="utf-8") as fh:
                cls.record = json.load(fh)

    def setUp(self):
        if self.record is None:
            self.skipTest("T-10's record is not present (development repository only)")

    @staticmethod
    def shape(v):
        if isinstance(v, dict):
            return {k: T10Record.shape(x) for k, x in v.items()}
        if v is None:
            return "null"
        return {bool: "bool", int: "int", str: "str"}.get(type(v), type(v).__name__)

    @staticmethod
    def same_shape(recorded, ours):
        """The record writes objects below the first level as "object"; null where ours has a value is allowed
        (fields the real body fills or leaves empty per customer: expires_at, billing_address, locale ...)."""
        if isinstance(recorded, dict):
            return isinstance(ours, dict) and set(recorded) == set(ours) and \
                all(T10Record.same_shape(recorded[k], ours[k]) for k in recorded)
        if recorded == "object":
            return isinstance(ours, dict)
        return recorded == ours or recorded == "null"

    def test_200_body_has_the_measured_fields(self):
        ours = self.shape(F.granted(F.key("t10-shape"), F.FAR_EXPIRY))
        rows = [w for w in self.record["wire"] if w["status"] == 200]
        self.assertGreaterEqual(len(rows), 1)
        for w in rows:
            with self.subTest(w["label"]):
                self.assertTrue(self.same_shape(w["body_shape"], ours), w["label"])
                self.assertEqual(sorted(w["fields_read_by_adapter"]), ["benefit_id", "expires_at", "status"])

    def test_404_bodies_are_the_measured_ones(self):
        by_detail = {b["detail"]: b for b in (F.NOT_FOUND, F.NOT_FOR_BENEFIT, F.NO_LONGER_ACTIVE)}
        rows = [w for w in self.record["wire"] if w["status"] == 404]
        self.assertEqual(sorted({w["error_body"]["detail"] for w in rows}), sorted(by_detail))
        for w in rows:
            with self.subTest(w["label"]):
                self.assertEqual(w["error_body"], by_detail[w["error_body"]["detail"]])
                self.assertEqual(w["fields_read_by_adapter"], ["error"])
        self.assertEqual({w["label"]: w["error_body"]["detail"] for w in rows if w["label"] in ("f", "g")},
                         {"f": F.NO_LONGER_ACTIVE["detail"], "g": F.NO_LONGER_ACTIVE["detail"]})

    def test_the_fake_server_answers_as_measured(self):
        """Registry mode, the cases of T-10 §2.1: the status, the 404 text and the adapter's outcome."""
        F.RELEASE[0] = threading.Event()
        fake = F.FakePolar()
        try:
            other_org = "11111111-2222-4333-8444-555555555555"
            ks = {n: F.key("t10-" + n) for n in ("valid", "unknown", "foreign", "other", "revoked", "disabled")}
            fake.registry = {ks["valid"]: (F.ORG, F.BENEFIT), ks["foreign"]: (other_org, F.BENEFIT),
                             ks["other"]: (F.ORG, F.OTHER_BENEFIT), ks["revoked"]: (F.ORG, F.BENEFIT),
                             ks["disabled"]: (F.ORG, F.BENEFIT)}
            fake.behaviours.update({ks["valid"]: ("200", F.FAR_EXPIRY), ks["foreign"]: ("200", F.FAR_EXPIRY),
                                    ks["other"]: ("200", F.FAR_EXPIRY), ks["revoked"]: ("revoked",),
                                    ks["disabled"]: ("disabled",)})
            measured = {w["label"]: w for w in self.record["wire"]}
            for name, label in (("valid", "a"), ("unknown", "b"), ("foreign", "c:predecessor-org_a"),
                                ("other", "d"), ("revoked", "f"), ("disabled", "g")):
                with self.subTest(name):
                    res = LV.validate(LV.Request(ks[name], REF), polar.PolarAdapter(fake.base))
                    rec = [r for r in fake.requests if r.get("key") == ks[name]][-1]
                    self.assertEqual(rec["status"], measured[label]["status"])
                    self.assertEqual(res.outcome, LV.VALID if name == "valid" else LV.INVALID)
        finally:
            fake.close()


class ZZNoLeak(unittest.TestCase):
    """Last: no file written under this module's temporary root holds the key sentinel or the customer's data."""

    def test_zz_no_key_anywhere(self):
        hits, n = [], 0
        for dp, dns, fns in os.walk(_TMP["root"]):
            for name in dns + fns:
                if F.SENTINEL in name:
                    hits.append(os.path.join(dp, name))
            for name in fns:
                n += 1
                b = read(os.path.join(dp, name), "rb")
                for s in (F.SENTINEL, F.EMAIL, F.CUSTOMER_NAME):
                    if s.encode() in b:
                        hits.append((os.path.join(dp, name), s))
        self.assertGreater(n, 0)
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
