# Vendor snapshots bundled with the IsoCheck Action

> The vendor snapshots bundled with the IsoCheck Action `v1.0.0` (`NagaYu/isocheck-action`), the first published
> version. This file is referred to by `LICENSE-PAID-TERMS.md` §3 (what the verdicts cover).

## What a snapshot is

A snapshot is a small JSON file that records, for one managed or local sandbox product, what that vendor's own
documentation said its **default** isolation posture was on the capture date, class by class (S1–S5), with the
verbatim sentence and the URL it came from. When a configuration names a vendor (see "How a snapshot is bound"),
the bundled detector composes that vendor's documented default in as the **lowest** layer, under your own files.

The Action bundles one fixed set of snapshots, captured on **2026-11-18**. The Action never fetches a snapshot and
never updates one: the set below is part of the bundle, checked against `vendor/MANIFEST.json` before every run.

## The bundled set

| Snapshot | Vendor | Product class (as recorded) | Captured | `max_age_days` | Stale from (`analyzed_at`) |
|---|---|---|---|---|---|
| `daytona-2026-11-18` | `daytona` | managed sandbox (container / VM / GPU classes) | 2026-11-18 | 120 | 2027-03-19 |
| `docker-sandboxes-2026-11-18` | `docker-sandboxes` | local secure-by-default sandbox | 2026-11-18 | 120 | 2027-03-19 |
| `e2b-2026-11-18` | `e2b` | managed microVM sandbox | 2026-11-18 | 120 | 2027-03-19 |
| `modal-2026-11-18` | `modal` | managed sandbox | 2026-11-18 | 120 | 2027-03-19 |

The cells each snapshot records (only `FINDING` and `PASS` cells carry a quote and a URL, and only they add
anything to the composed posture; `NOT_APPLICABLE` and `NOT_DETERMINABLE` cells add nothing):

| Snapshot | S1 | S2 | S3 | S4 | S5 | Documentation cited |
|---|---|---|---|---|---|---|
| `daytona-2026-11-18` | NOT_APPLICABLE | PASS | FINDING | NOT_DETERMINABLE | FINDING | <https://www.daytona.io/docs/en/isolation/> |
| `docker-sandboxes-2026-11-18` | NOT_APPLICABLE | PASS | PASS | PASS | PASS | <https://docs.docker.com/ai/sandboxes/security/defaults/> |
| `e2b-2026-11-18` | NOT_APPLICABLE | PASS | FINDING | NOT_DETERMINABLE | NOT_APPLICABLE | <https://docs.e2b.dev/sandbox/internet-access>, <https://docs.e2b.dev/secrets> |
| `modal-2026-11-18` | NOT_APPLICABLE | NOT_DETERMINABLE | FINDING | NOT_DETERMINABLE | NOT_APPLICABLE | <https://modal.com/docs/guide/sandbox-networking> |

Files (`vendor/snapshots/`, byte-identical to `snapshots/` of the detector's source, tree `1597cabb`; the same
bytes as in the public repository's v1.0.1):

| File | git blob | sha256 |
|---|---|---|
| `daytona-2026-11-18.json` | `cd34b7a3686a80b99a7b388805fb564e8aeac386` | `75d2ef6f211597029dfd23e4f6079471e931d9f6400c5b52a0f79e8b84cfdfbe` |
| `docker-sandboxes-2026-11-18.json` | `8253184f6a2b037ffe75ac5bf5bc0e86fa84c05d` | `7f24d02114ed54028d51f52d79d530d77eea40a4a40ec34db9fcb3dd40c49329` |
| `e2b-2026-11-18.json` | `eea40df2be1052dde80c9e9de1f0525a5baa04ca` | `be15f0c20189e32cbbbbd2e58e1e9055d452008f61e91faa9d9a7501f9c0a913` |
| `modal-2026-11-18.json` | `9a90732bc3e68a32940dc7752d9495bc49a2697b` | `737593fb4161f5ef90695a3ef78c1694010f32fc293666d434e513a3aa2c2207` |

## How a snapshot is bound

At most one vendor is bound per target; the first hint found wins.

| How | Where | `snapshots_used[].bound_by` in the verdict |
|---|---|---|
| An explicit hint | Compose: top-level `x-isocheck: {vendor: <name>}`. devcontainer.json: `x-isocheck: {vendor: <name>}` or `customizations.isocheck.vendor` | `x-isocheck` |
| A marker in the configuration (SPEC A1) | The final stage of the Dockerfile the target builds is `FROM docker/sandbox-templates…` (or `docker.io/docker/sandbox-templates…`): binds `docker-sandboxes` | `marker:FROM <image>` |

`<name>` is one of `daytona`, `docker-sandboxes`, `e2b`, `modal`. A name with no bundled snapshot is recorded in
the verdict's `unresolved_references` (kind `snapshot`) and nothing is bound. No other image is a marker (E2B images
are deliberately not: E2B sets egress per sandbox in SDK calls, which IsoCheck does not read).

## When the set goes stale

A snapshot is **stale** when `analyzed_at` is more than `max_age_days` (120) days after its capture date. For the
bundled set that is every run with `analyzed_at` on or after **2027-03-19** (the Action's default `analyzed_at` is the
UTC date of the run).

When a stale snapshot decides a class, the detector downgrades that class to `INDETERMINATE` — a `PASS` included —
with a note saying so, so that an old vendor default is never a silent pass. With the Action's default
`indeterminate: warn`, a run whose worst result is `INDETERMINATE` **passes with a warning** (exit 0). Set
`indeterminate: fail` if a stale snapshot must fail your CI. The summary of every run shows each bound snapshot's
capture date, age and whether it is stale.

Only targets that bind a vendor are affected. A configuration that names no vendor is judged from your files alone
and does not go stale.

## What the licence covers

The paid licence's verdicts are for this bundled detector (1.1.x) **with this set of snapshots**
(`LICENSE-PAID-TERMS.md` §3). A newer capture of any vendor's documentation is not part of Action 1.x and is not
promised. Whether a new set is captured before 2027-03-19, and how it would be shipped, is an owner decision that is
still open: it is to be decided before 2027-03-18, and a new set would be released in the public repository first
and only then bundled into a new version of the Action.

Changes in a vendor's documentation after 2026-11-18 are not reflected. A snapshot records what the vendor
documented, not what the vendor's service does at run time.

## Third-party text

Each `FINDING` and `PASS` cell quotes one sentence of the vendor's documentation verbatim, with its URL. The quoted
text belongs to its vendor. See `THIRD_PARTY.md`.
