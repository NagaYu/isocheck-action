# IsoCheck Action — developer notes and quarterly maintenance

> Developer notes for the IsoCheck Action, published in `NagaYu/isocheck-action` from its first published version,
> `v1.0.0`. Source of truth: `BUSINESS-PHASE1-DESIGN.md` §2.4 and §14 T-14 in the development repository. The owner
> ratified this procedure on 2026-12-05 (`BUSINESS-PHASE2-14.md` §7). `tests/test_t14_development.py` checks the
> paths, test names and values written here against the repository.

This file is for whoever maintains the Action: the owner, a later session, or a buyer who takes it over. It says how
to run the checks, and what to do every quarter so that the bundle does not silently fall behind Polar, the
vendors' documentation or the detector. The customer-facing documents are `README.md`,
`EULA.md`, `LICENSE-PAID-TERMS.md`, `SNAPSHOTS.md` and `THIRD_PARTY.md`; this file is not one of them.

**Two repositories.** The Action is this folder (`action/`). It is built from the **development repository** (the
folder above it, `CellWall`, local and private: detector source `isocheck/`, `snapshots/`, `tests/`, the bench, the
holdouts, `DECISIONS.md`, the design and the task reports). The public detector repository is `NagaYu/isocheck`; its
local clone is expected next to the development repository as `../isocheck-public`. All commands below are run from
the development repository's root unless a line starts with `cd action`.

## Layout

| Path | What |
|---|---|
| `action.yml` | composite Action. Pins `actions/setup-python` v7.1.0 and `actions/cache` v6.1.0 by commit SHA; Python `3.12` |
| `vendor/isocheck/` (18 files), `vendor/snapshots/` (4), `vendor/yaml/` (PyYAML 6.0.3, 17 + LICENSE), `vendor/LICENSE` | the bundle: byte copies, never edited by hand |
| `vendor/MANIFEST.json` | `isocheck.vendor-manifest/v1`: source commit and trees, baseline, exceptions E-1 / E-2, every file's git blob and sha256. Written only by `tools/build_vendor.py` |
| `wrapper/` | the wrapper (standard library only). `vendor_check.py` is check 1 (sha256 of the bundle; runs before the detector in every run). `polar.py`, `licence*.py` are RepoGrant's licence code (commit `ca8a8ae`) with IsoCheck's names |
| `tools/pins.py` | the values the design fixes (trees, blobs, exceptions, PyYAML version). Changing one is a design change, never a tooling change |
| `tools/build_vendor.py` | rebuilds `vendor/` and `MANIFEST.json` from a commit of the development repository. Never run by the Action |
| `tools/verify_source.py` | check 2: the bundle is the development repository's commit, and differs from the GATE 2 baseline only by the recorded exceptions |
| `tests/` | `test_vendor_identity.py` (T-1), `test_t2_scan.py` … `test_t9_docs.py`; `polar_fake.py` (a fake Polar server on 127.0.0.1, test material only) |

## Commands

The whole suite (run on 3.10, 3.11, 3.12 and 3.13 before any release; 3.12 is what the Action uses):

```bash
python3.12 -B -W error::ResourceWarning -m unittest discover -s action/tests
```

The two identity checks of design §3.5 (both must print OK):

```bash
cd action && python3 -E -s -B -m wrapper.vendor_check vendor
```

```bash
python3 -I -B action/tools/verify_source.py
```

A rebuild of the bundle into a scratch folder must be byte-identical to `vendor/` (proves `MANIFEST.json` and the
copies come from the recorded commit). `<site>` is the `site-packages` that holds `pyyaml-6.0.3.dist-info`; the
command after it prints it for the interpreter you have:

```bash
python3 -I -B action/tools/build_vendor.py --commit "$(python3 -I -c 'import json;print(json.load(open("action/vendor/MANIFEST.json"))["source"]["commit"])')" --pyyaml-site <site> --out <scratch>/vendor && diff -r <scratch>/vendor action/vendor
```

```bash
python3 -I -c 'import os, yaml; print(yaml.__version__, os.path.dirname(os.path.dirname(yaml.__file__)))'
```

One group of tests: `-p <file>` and `-k <class>`, for example

```bash
python3.12 -B -m unittest discover -s action/tests -p test_t4_licence.py -k C6Adapter -v
```

---

## Quarterly maintenance

**When:** the first week of January, April, July and October (design §9.1, RepoGrant design §2.3). The first run
is January 2027. Also run M1 whenever Polar announces an API change. **Who:** a session the owner starts. **What it may do:** read public pages and repositories, and run
the commands here. **What needs the owner first:** every push, release, tag or publication; any change to
`vendor/`, the detector or the five customer documents; anything sent to Polar (sandbox included) or to another
product's folder. Nothing in this procedure spends money.

Each run writes one record (see "Where records go") with one row per step: what was read (URL or command, UTC
date and time), the result, and "no change" or the change found. A step that could not be done is recorded as not
done, with the reason.

### M1. Following Polar's API (C6; design §9.1)

What the Action depends on (`wrapper/polar.py`): it sends no `Polar-Version` header, so Polar answers with its
Current version. It sends `POST /v1/customer-portal/license-keys/validate` (production `https://api.polar.sh`,
sandbox `https://sandbox-api.polar.sh`) with exactly `key`, `organization_id`, `benefit_id`. From a 200 it reads only
`status`, `benefit_id` and `expires_at`. A 404 is `INVALID` only with the documented body
`{"error": "ResourceNotFound", …}`; any other shape is `MISCONFIGURED` (fail-open, `PAID_UNVERIFIED`). A 429's
`Retry-After` longer than the time left ends the check at once (RepoGrant BR-52).

Two IsoCheck changes around it (ACTION-AUDIT.md §7, 2026-12-20). Before anything is sent, `wrapper/__main__.py`
`KEY_SHAPE` (1–128 characters of `A–Z a–z 0–9 - _`) rejects a key of any other shape as `FREE_INVALID`, with no
request and no cache; IsoCheck's keys are an upper-case UUID without a prefix (36 characters, T-10). **If the
benefit's key prefix is ever set in Polar, check that the generated keys still match `KEY_SHAPE`** (a mismatch
turns every paying customer free). And `wrapper/licence.py` `run()` keeps the decided state when the cache record
cannot be written (L-2): the one place the copied code differs from RepoGrant's beyond the names, which
`tests/test_t4_licence.py` `IC_ADDED` lists (`tries`). RepoGrant's and FlagParity's copies still have L-2: pass it on
with the M1 step 6 hand-over (writing into their folders needs the owner).

Where to look:

- API change log: <https://polar.sh/docs/changelog/api.md>
- Versioning: <https://polar.sh/docs/api-reference/versioning.md>
- The endpoint: <https://polar.sh/docs/api-reference/customer-portal/license-keys/validate>
- License keys: <https://polar.sh/docs/features/benefits/license-keys> and
  <https://polar.sh/docs/features/benefits/validate-license-keys>

| # | Step | Done when |
|---|---|---|
| 1 | Read the change log and the versioning page since the last run. For every version or entry that touches license keys or the customer portal, extract the change to the validate endpoint | for each of the four points — the 3 fields read, the 404 body, the request's required fields, the status codes (including 429 and `Retry-After`) — "no change" or the change, quoted with its URL and date |
| 2 | Note which version is Current and whether a new one has a date on which it becomes Current (U-7 in RepoGrant's design: not known whether there is a delay) | recorded |
| 3 | If a point changed: **fix the fake server's shape**, not the adapter first. Add the new response next to the old one in `tests/polar_fake.py` (`granted()` is the 200 body, `NOT_FOUND` the 404 body, with `NOT_FOR_BENEFIT` and `NO_LONGER_ACTIVE` the other measured 404 texts, `behaviours` / `scenario` the rest) and add a case for it in `tests/test_t4_licence.py` `C6Adapter.test_mapping_table`. Run `-p test_t4_licence.py` and `-p test_t5_wiring.py` | old and new shapes both give the outcome the table in `polar.py`'s docstring says. If the new shape gives a wrong outcome, the adapter must change: that is step 5 |
| 4 | **Measurements** (after T-10 exists; needs Polar accounts, C1): validate in Polar's sandbox a valid, a revoked and an expired key, and a key of another product's organisation, with the tool T-10 leaves (RepoGrant's equivalent is its `tests/t10_sandbox_measure.py`). Replace the recorded responses only with what was measured, and say so in the fixture's provenance | four outcomes as expected, the raw answers kept with the run's record (the key itself never written) |
| 5 | If the adapter must change: it is RepoGrant's code. Change it the way RepoGrant does, then copy it (see M5 "RepoGrant's licence code"), run the whole suite, and release an Action patch (owner approval) | released, or "no change needed" recorded |
| 6 | Pass the result to RepoGrant and FlagParity (the design shares Polar results between the three products). Record what was handed over; writing into their folders needs the owner | hand-over recorded |

T-10 (2026-12-06) measured step 4 in the sandbox except the expired key and the 429 (`BUSINESS-PHASE2-10.md`);
the fake server's 200 and 404 bodies follow that record, and `tests/test_t4_licence.py` `T10Record` checks them
against it when the development repository is present. T-11 set the identifiers, so a key given to the shipped build
is verified with Polar production: a Polar change now reaches customers with a key. The tests never send to Polar:
the unset state is tested with the identifiers None in memory, and real processes run a copy of the Action whose
base URL is the fake server (`tests/test_t5_wiring.py` `action_copy`).

### M2. Competing tools

Kept in the development repository, not here: `MAINTENANCE.md` at its root (owner decision 2026-12-05). Run it in
the same quarterly run and record it in the same record.

### M3. The age of the bundled snapshots (R-7; design §3.7)

The four snapshots in `vendor/snapshots/` were captured on 2026-11-18 with `max_age_days` 120. `snapshots.is_stale`
is `age > max_age_days`, so they are fresh up to `analyzed_at` 2027-03-18 and **stale from 2027-03-19**. A target
bound to a stale snapshot gets `INDETERMINATE` for the classes the snapshot decides; with the default
`indeterminate: warn` the run passes with a warning (`SNAPSHOTS.md`, "When the set goes stale"). Print the dates
from the bundle itself each quarter:

```bash
python3 -I -B -c 'import json, glob, datetime as d
for p in sorted(glob.glob("action/vendor/snapshots/*.json")):
    s = json.load(open(p, encoding="utf-8")); r = d.date.fromisoformat(s["retrieved_at"])
    print(s["snapshot_id"], "captured", r, "max_age_days", s["max_age_days"], "stale from", r + d.timedelta(days=s["max_age_days"] + 1))'
```

And check the boundary with the bundled detector (2027-03-18 fresh, 2027-03-19 stale, `warn` → 0, `fail` → 3):

```bash
python3.12 -B -m unittest discover -s action/tests -p test_t9_docs.py -k Snapshots -k ExitCodes -v
```

**Ask the owner before the set goes stale.** The default, until the owner decides otherwise, is **not to
re-capture**: the set goes stale on 2027-03-19 and that is disclosed (design §3.7, R-7). The owner must be asked
explicitly, with the facts below, **at the latest in the January 2027 run**, and the answer recorded in
`DECISIONS.md`. Aim for a decision by **2027-02-15**, so that a re-capture, the regression runs, the public release
and the Action release fit before 2027-03-18 (a working date with no source, ratified 2026-12-05). Give the owner:

1. the stale date and what customers see (above);
2. how many of the 4 snapshots' cells decide a verdict (`FINDING` / `PASS`; `SNAPSHOTS.md` has the table);
3. whether any vendor's cited page changed (open each `doc_url` read-only and compare the `quote`; a change is a
   reason to re-capture, no change is not a reason to keep the set);
4. what a re-capture costs: a new exception E-3, a public release first, and new paid terms (`LICENSE-PAID-TERMS.md`
   §3 ties the licence to the set captured 2026-11-18).

If no decision is recorded by 2027-03-18, record "default applied: not re-captured" and, in the April 2027 run,
check that a vendor-bound target is `INDETERMINATE` with the run's own date.

**If the owner decides to re-capture (E-3).** This is a new exception to the bundling rule (design §3.1, §3.7):
data that changes verdicts, decided by the owner, in the development repository first.

1. Record the decision in `DECISIONS.md` (E-3: which vendors, the new capture date, `max_age_days` unchanged unless
   decided).
2. Capture by hand as SPEC §5 says ("How a Phase 1 snapshot is produced"): the vendor's own page only; the verbatim
   sentence, URL, retrieval date and any version string; the class verdict under SPEC §1; a second retrieval on a
   different day. Write `snapshots/<vendor>-<YYYY-MM-DD>.json` in the development repository and remove the old file
   of that vendor (`git rm`): the loader keeps one snapshot per vendor (the last file name wins) and the bundle is
   pinned at 4 files.
3. Compare old and new, cell by cell (prints nothing when nothing changed):

   ```bash
   python3 -I -B - OLD_DIR NEW_DIR <<'EOF'
   import json, os, sys
   def load(d):
       out = {}
       for f in sorted(os.listdir(d)):
           if f.endswith(".json"):
               with open(os.path.join(d, f), encoding="utf-8") as fh:
                   s = json.load(fh)
               for e in s["entries"]:
                   out[(s["vendor"], e["class"])] = (e["verdict"], e.get("default"), e.get("doc_url"), e.get("quote"))
       return out
   old, new = load(sys.argv[1]), load(sys.argv[2])
   for k in sorted(set(old) | set(new)):
       a, b = old.get(k), new.get(k)
       if a is None or b is None:
           print(k, "only in", "new" if a is None else "old")
           continue
       for i, name in enumerate(("verdict", "default", "doc_url", "quote")):
           if a[i] != b[i]:
               print(k, name, repr(a[i]), "->", repr(b[i]))
   EOF
   ```

   (`OLD_DIR` = `action/vendor/snapshots`, `NEW_DIR` = the development repository's `snapshots/`.) A changed
   `verdict` or `default` changes customers' verdicts; list each one for the owner and for the release notes. A
   changed `quote` or `doc_url` alone does not.
4. Run the development repository's tests and the bench, and the holdouts **as regression only** (never as a GATE 2
   re-run, P-3). Every bench and holdout case fixes `analyzed_at` in its `meta.json` (2026-11-18 or 2026-12-03,
   as of 2026-12-05), so a capture dated later gives a negative age there, which `is_stale` treats as fresh; the
   development tests use `analyzed_at` 2026-11-18 and `tests/test_smoke.py` names the snapshot ids. Record every
   difference and explain each by a changed cell.
5. The owner confirms; commit in the development repository. Then follow M4 from step 3 (public release first,
   then the bundle). `tools/pins.py` `SNAPSHOTS_TREE` changes; the tooling has no field for a snapshots exception
   in `MANIFEST.json` yet (`exceptions` lists `isocheck/` files only): adding one is part of E-3.
6. In the Action: `SNAPSHOTS.md` (the set table, the blobs, the stale date, and the sentence on the open
   re-capture decision), `README.md` "Versions", `LICENSE-PAID-TERMS.md` §3, and the tests that name the old ids or dates
   (`grep -rn 2026-11-18 action/tests`, and 2027-03-19).

### M4. Raising the detector version (design §3.1, §3.5, §3.6)

The Action's verdict JSON must be the public command line's stdout byte for byte (I-1), so the order is fixed:
**development repository → public repository → bundle → Action release.** A change to the detector is never made
in `vendor/`.

1. **Owner decision.** A detector change is a new exception (E-3 or later; design §3.1: anything outside E-1 / E-2
   needs its own owner decision). Record it in `DECISIONS.md`: the files, the reason, the version number (E-2
   chose `1.1.0` because the meaning changed; a wrapper-only Action release does not change the detector version).
2. **Development repository.** Make the change with its tests on a branch. Regression, as T-0 did
   (`BUSINESS-PHASE2-0.md`, V-1 to V-7): the unit tests, the bench (`bench_runner.py`), holdouts v1–v5 re-run as
   regression (not a gate), determinism (two runs, same bytes), and the tree difference:

   ```bash
   git diff --name-only fab9cce5e1ab3a18e9ba2dbdd25a1df8643284ee NEW_COMMIT:isocheck
   ```

   must list exactly the exception files (today `epm.py` and `version.py`). The owner confirms, then commit.
3. **Public repository first (R-6).** Release the new commit's `isocheck/` and `snapshots/` in `NagaYu/isocheck`
   as the new tag (owner approval for every push and tag). Check the trees match:

   ```bash
   git -C ../isocheck-public rev-parse NEW_TAG:isocheck NEW_TAG:snapshots
   ```

   must print the development commit's trees (`git rev-parse NEW_COMMIT:isocheck NEW_COMMIT:snapshots`).
4. **Pins.** In `tools/pins.py`: `SOURCE_ISOCHECK_TREE`, `EXCEPTIONS` (add the new entry with its before and after
   blobs), `SNAPSHOTS_TREE` if the snapshots changed, `PUBLIC_RELEASE_TAG` and `PUBLIC_RELEASE_COMMIT` (the commit
   the new tag points to). Two limits of the current tooling, to be
   changed in the same task if they apply: an exception may not touch a file that E-1 or E-2 already changed (one
   before / after pair per path), and the file set must equal the baseline's (no file added or removed;
   `ISOCHECK_FILES` 18).
5. **Rebuild the bundle** (replaces `action/vendor/` atomically; refuses and leaves it untouched if the source
   disagrees with the pins):

   ```bash
   python3 -I -B action/tools/build_vendor.py --commit NEW_COMMIT --pyyaml-site <site>
   ```

   `MANIFEST.json` is regenerated. `build_vendor.py` reads `public_release.commit` and `isocheck_tree` from the
   public clone's `PUBLIC_RELEASE_TAG` and refuses unless the tag is `PUBLIC_RELEASE_COMMIT` and its `isocheck/` is
   `SOURCE_ISOCHECK_TREE`; `verify_source.py` checks 1 and 6 compare them again. This is why step 3 comes first.
6. **Identity**: the two checks in "Commands" and `-p test_vendor_identity.py`. Rebuilding twice gives the same
   bytes.
7. **I-1 again.** The I-1 tests run the public CLI from `git archive` of `MANIFEST.json`'s `source.commit` (not
   from `vendor/`) and compare bytes with the Action in every mode and licence state:

   ```bash
   python3.12 -B -m unittest discover -s action/tests -p test_t8_invariants.py -k I1Modes -k I1Pipeline -k Clock -v
   ```

   They skip, with a reason, if the commit is not in the development repository: a skip here is a failure of this
   step. Then the cross-version measurement (U-5); `--out` keeps it from overwriting T-8's records in
   `reports/business-phase2-8/`:

   ```bash
   python3 -B reports/business-phase2-8/cross_version.py --work <scratch>/work --out <scratch>/out
   ```

8. **The version table.** Update, to the new values: `README.md` "Versions" (the detector, the public command line,
   the snapshots if changed), `THIRD_PARTY.md` (the detector's version, commit and tree), `SNAPSHOTS.md` if the
   snapshots changed, `LICENSE-PAID-TERMS.md` §3 (the licence covers 1.1.x: a new minor version needs new terms),
   and `tests/test_t9_docs.py` (`Bundle`, `ThirdParty`, `Snapshots` check these tables against the bundle, so they
   fail until the documents agree). If `SCHEMA_VERSION` of the verdict changed (a breaking change, SPEC §4), also
   `wrapper/launcher.py` `SCHEMA_VERSION` and every reader of the verdict (`render.py`, `diff.py`, `org.py`,
   `sarif.py`, `junit.py`).
9. Run the whole suite on 3.10–3.13 and release the Action (a new `v1.x.y` tag and move `v1`; owner approval).
   Record it.

### M5. Also each quarter

- **Pinned Actions**: `actions/setup-python` v7.1.0 (`6d4fd22b`) and `actions/cache` v6.1.0 (`55cc8345`). Note new
  releases and security advisories (`gh api repos/actions/setup-python/releases/latest`, the same for
  `actions/cache`, and `gh api repos/actions/setup-python/security-advisories`). Changing a pin is an Action release.
- **RepoGrant's licence code.** `tests/test_t4_licence.py` `T4Copy` compares `wrapper/polar.py` and `licence*.py`
  (`tests/polar_fake.py` no longer: it follows IsoCheck's own T-10 measurement since T-11) with RepoGrant's files
  (commit `ca8a8ae`, by sha256) in `../RepoScope/action/` when that folder is present. A skip saying "RepoGrant's … changed since ca8a8ae" means RepoGrant changed its licence code:
  read RepoGrant's change and its decision, copy it with IsoCheck's names, update the commit and the sha256 values
  in the tests (`RG_COMMIT`, `RG_SHA256`) and in each file's provenance paragraph, and run the suite.
- Run the whole suite on the current tree with each Python version and record the counts (pass, skip, fail).
- The identity checks (both) and the reproducible rebuild in "Commands".

## Where records go

All records live in the **development repository**, not in the Action repository.

| What | Where |
|---|---|
| A quarterly run | `MAINTENANCE-<YYYY>-Q<k>.md` at the development repository's root (for example `MAINTENANCE-2027-Q1.md`), one table per step M1–M5, with raw outputs under `reports/maintenance-<yyyy>-q<k>/` (owner decision 2026-12-05) |
| Every owner decision (R-7 / E-3, a new exception, a version number) | `DECISIONS.md` (development repository; not published): a new `### D-<n>` entry, `[OWNER, <date>]` when decided, `[PENDING OWNER]` while open |
| A detector or snapshot change (M3 E-3, M4) | its own task report in the development repository (as `BUSINESS-PHASE2-0.md` was for E-1 / E-2) with the regression records under `reports/` |
| Polar results for RepoGrant and FlagParity | the run's record; the hand-over to their folders only with the owner's approval |

A run commits nothing by itself: the owner confirms each commit.
