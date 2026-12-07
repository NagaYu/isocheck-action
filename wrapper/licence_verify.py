"""MoR-independent key verification interface (BUSINESS-PHASE1-DESIGN.md §9.1; FP design §2.1; T-4).

Provenance: copied from RepoGrant `../RepoScope/action/wrapper/licence_verify.py` at RepoScope commit
ca8a8ae8a917bf51f7e589d6f784a114dbebb187 (last change to the file: 15828bb; file sha256
a17c84ac51b335719af2b7be39c04ac0cf3a488f32c6289fef5280f02fb70207), itself copied from FlagParity (with the J-78
comment synced, RG BR-52). Adapted for IsoCheck: this docstring only (no code change). Section numbers (§2.x) and
J-numbers below are FlagParity's design and decisions, which RepoGrant's design §2 and IsoCheck's design §9.1 inherit.

    validate(request, adapter) -> Result

Outcome (§2.1 table):
  VALID          the MoR answered "this key can be used now"
  INVALID        the MoR answered definitively "this key cannot be used" (not found, revoked, disabled, expired)
  TRANSIENT      no usable answer (network, timeout, 429, 5xx, a body that is not JSON)
  MISCONFIGURED  our own request or our reading of the answer is wrong (Polar 422 / 400, a response that does not
                 have the documented shape, a bad provider_ref)

The state machine, the cache and the retries (§2.4-§2.5) are wrapper.licence (T-5). An adapter makes exactly one
request per call and never retries; the retry/time budget numbers below are R-3's and are used by wrapper.licence.

Secrets (§2.7): the key lives only in Request.key. It is never part of a Result, of repr()/str() of a Request, of an
exception message, or of anything written anywhere. A Result carries only fixed classification codes, the expiry
time and Retry-After; nothing from the response body other than `expires_at` is kept.
"""
import math

VALID = "VALID"
INVALID = "INVALID"
TRANSIENT = "TRANSIENT"
MISCONFIGURED = "MISCONFIGURED"
OUTCOMES = (VALID, INVALID, TRANSIENT, MISCONFIGURED)

# R-3 / §2.1 / §2.3 numbers. T-4 uses the first two (one request); the rest are for T-5's retry loop.
PER_REQUEST_TIMEOUT_S = 10.0   # §2.1: default upper bound of one request
TOTAL_BUDGET_S = 30.0          # §2.3 / R-3: upper bound of the whole verification; one request never exceeds it
MAX_ATTEMPTS = 3               # §2.3 / R-3
BACKOFF_S = (1.0, 2.0, 4.0)    # §2.3: 5xx and timeouts
RETRY_AFTER_CAP_S = 10.0       # §2.3: 429 Retry-After is followed up to this (J-78: longer than the budget left -> stop)
RETRY_JITTER_S = (0.0, 2.0)    # §2.3: random jitter added to the 429 wait


class Request(object):
    """One verification request. `key` is secret; `provider_ref` holds the MoR's public constants."""

    __slots__ = ("key", "provider_ref", "timeout_s")

    def __init__(self, key, provider_ref, timeout_s=PER_REQUEST_TIMEOUT_S):
        self.key = key
        self.provider_ref = dict(provider_ref or {})
        self.timeout_s = timeout_s

    def __repr__(self):
        return "Request(key=<redacted>, provider_ref=%r, timeout_s=%r)" % (self.provider_ref, self.timeout_s)

    __str__ = __repr__

    def __reduce__(self):  # never serialised (pickle would carry the key)
        raise TypeError("licence_verify.Request is not serialisable")


class Result(object):
    __slots__ = ("outcome", "provider", "detail", "expires_at", "retry_after_s")

    def __init__(self, outcome, provider, detail, expires_at=None, retry_after_s=None):
        if outcome not in OUTCOMES:
            raise ValueError("unknown outcome")
        self.outcome = outcome
        self.provider = provider
        self.detail = detail
        self.expires_at = expires_at          # "YYYY-MM-DDTHH:MM:SSZ" (UTC) or None; only as returned by the MoR
        self.retry_after_s = retry_after_s    # float >= 0 or None (429 only)

    def to_dict(self):
        return {"outcome": self.outcome, "provider": self.provider, "detail": self.detail,
                "expires_at": self.expires_at, "retry_after_s": self.retry_after_s}

    def __eq__(self, other):
        return isinstance(other, Result) and self.to_dict() == other.to_dict()

    def __repr__(self):
        return "Result(%s)" % ", ".join("%s=%r" % kv for kv in sorted(self.to_dict().items()))

    __str__ = __repr__


def effective_timeout(timeout_s):
    """The bound of one request: a positive finite number, at most TOTAL_BUDGET_S. None if unusable."""
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)):
        return None
    t = float(timeout_s)
    if not math.isfinite(t) or t <= 0:
        return None
    return min(t, TOTAL_BUDGET_S)


def validate(request, adapter):
    """Run one verification through `adapter`. Never raises and never returns anything but a Result."""
    provider = getattr(adapter, "provider", "unknown")
    try:
        res = adapter.validate(request)
    except Exception:  # noqa: BLE001 - an adapter bug is our fault, not the customer's; no message is kept
        return Result(MISCONFIGURED, provider, "internal")
    if not isinstance(res, Result):
        return Result(MISCONFIGURED, provider, "internal")
    return res
