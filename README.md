# IsoCheck Action

> The IsoCheck Action, published in `NagaYu/isocheck-action`. Its first published version is `v1.0.0` (major tag
> `v1`), which bundles the IsoCheck detector 1.1.0, released first as `v1.1.0` of the public repository
> `NagaYu/isocheck`. This README, `EULA.md` and `LICENSE-PAID-TERMS.md` have not been reviewed by a lawyer, and
> nothing here is legal advice.
>
> **The Polar organisation and benefit identifiers of this build are set** (`wrapper/licence_config.py`): a
> licence key given to the Action is verified with the licence service once per run (see "Data").

IsoCheck checks the agent-sandbox configuration you commit — devcontainer.json, the
Compose files it uses and the Dockerfile it builds — and composes them the way the
tools do. It reports when the effective egress contradicts an isolation claim, naming
the file that isolated and the file that weakened it, plus privileged defaults,
secret exposure and cross-session persistence. Deterministic and offline: the
detector reads only your files.

The free Action gates CI and writes JSON. A licence (US$240 per GitHub account,
12 months, no auto-renewal) adds a semantic diff — did this PR loosen the sandbox? —
and organisation-wide scans; SARIF and JUnit are included.

Disclosure: this detector failed its sealed GATE 2 (holdout v5: clean false-positive
rate 0.06 against a 0.05 limit; recall 1.00 for every class). The one defect behind it
is fixed in 1.1.0; GATE 2 was not re-run. Details: [GATE 2 for this version](#gate-2-for-this-version-fail-disclosed-not-re-run).

## Versions

| Part | Version | Where it shows |
|---|---|---|
| This Action | `v1.0.2` (major tag `v1`) | `uses: NagaYu/isocheck-action@v1` |
| The bundled detector | `1.1.0` | `isocheck_version` in every verdict JSON |
| The verdict JSON format | `1` | `schema_version` in every verdict JSON |
| The bundled vendor snapshots | captured `2026-11-18` (stale from 2027-03-19) | `snapshots_used` in a verdict; `SNAPSHOTS.md` |
| The public command line it matches | `NagaYu/isocheck` `v1.1.0` | `vendor/MANIFEST.json` |
| PyYAML (bundled) | `6.0.3`, pure Python | `THIRD_PARTY.md` |
| Python on the runner | `3.12` (`actions/setup-python`) | — |

The Action's version and the detector's version are different numbers on purpose: the detector's `1.1.0` is part of
the bytes of every verdict, and an Action release that changes only the wrapper does not change it.

### Changes in `v1.0.2`

`v1.0.2` changes only the wrapper; the detector, its snapshots, the price and the terms are unchanged. What you can
see change:

- **A configuration that crashes the detector now fails the step** (`2` by default, as an input error of that
  target). Before, it counted as an internal error and passed with the default `on-error: warn` ("Exit codes").
- **`path`, `head-path` and `base-path` must lead inside the workspace, and `out-dir` inside the workspace or
  `$RUNNER_TEMP`** (absolute paths and symlinks included); otherwise the step fails with an input error before
  anything runs ("Inputs").
- **The detector does not read outside the tree**: a file or reference that leads outside it (`..`, an absolute path
  or a symlink) makes the target an input error, where the public command line would read it ("Data, the
  network and the cache", "Files written").
- **A licence key that does not have the shape of a key is `FREE_INVALID`** and is not sent; a failure to save the
  licence cache no longer turns a "not valid" answer into a paid run. The fail-open rule is described as it works
  ("Licence states").
- Logs, annotations and the job summary clean text from your files: the detector's error output has `::` and `##[`
  broken up, control and bidirectional characters become U+FFFD, and the summary shows no link, mention or emoji made
  from it ("How the Action runs").

## GATE 2 for this version: FAIL (disclosed, not re-run)

IsoCheck's GATE 2 runs a holdout corpus that is written from the SPEC, sealed before any
execution, and run exactly once against the detector.

- **v1.0 / v1.0.1 (published 2026-11-18).** The first sealed run failed (S5 recall 0.82
  [9/11], a Compose `security_opt` colon idiom the parser missed). After the fix, a new
  sealed holdout (v2) passed. See `GATE2.md` and `GATE2-RERUN.md`.
- **The semantics changed after that.** Business Gate 0 found that the widely copied
  Claude Code reference devcontainer, which restricts egress with a firewall script, was
  graded S3 High. The owner amended the SPEC (Amendments A1/A2, 2026-12-03). The v2 PASS
  does not apply to the amended detector, so GATE 2 was re-sealed:
  - **v3 (62 cases): FAIL** — clean false-positive rate 0.08 [2/25] (limit 0.05); three
    cases disagreed with the SPEC-derived expectations. Three defects were fixed.
  - **v4 (69 cases): FAIL** — S2 recall 0.86 [6/7] (floor 0.90); four cases disagreed.
    Four defects were fixed, and five further code-read limits were closed.
  - **v5 (82 cases): FAIL** — clean false-positive rate **0.06 [2/35]** (limit 0.05);
    two cases disagreed. Recall was **1.00 for every class** (S1 3/3, S2 9/9, S3 11/11,
    S4 6/6, S5 18/18) and all 82 cases were deterministic.
- **The cause of the v5 failure was one defect.** The firewall-command match treated
  `firewall` as a substring but the tool names (`iptables`, `ip6tables`, `nft`,
  `nftables`, `ufw`, `ipset`) only as stand-alone words, so a script named like
  `iptables-apply-agent` or `ipset-allowlist.sh` was not recognised. One config was
  graded S3 High and another S5 Critical when they should not have been. Both errors
  over-report; neither hides a finding.
- **A stop rule set before v5 applied:** if v5 failed on a new defect, the
  seal-run-fix loop would stop and the failure would be disclosed as is. It did, so
  there is no v6. **The GATE 2 record for this detector is FAIL (v5).**
- **The defect is fixed in 1.1.0, and GATE 2 was not re-run.** The fix was checked by
  unit tests and by re-running the already-used holdouts v1–v5 and the dev bench as
  regression benches (holdouts v1–v4: no case changed; holdout v5: no class verdict
  differed from the SPEC-derived expectations, 410/410; the dev bench of 48 cases: the
  GATE 1 numbers were met), recorded in the
  [`v1.1.0` release notes](https://github.com/NagaYu/isocheck/releases/tag/v1.1.0). A re-run of a used holdout is not
  a gate result, and we do not present it as one.

Full records: `GATE2-RESEAL-REPORT.md` (v3), `GATE2-V4-REPORT.md` (v4),
`GATE2-V5-REPORT.md` (v5), and the fix reports. The holdout corpora are never published.
The records are in the public repository `NagaYu/isocheck` at the tag `v1.1.0`.

## What it checks

The checks are done by the IsoCheck detector, bundled byte for byte (`vendor/isocheck/`, `vendor/MANIFEST.json`).
For each target — one configuration: a devcontainer.json with the Compose files and Dockerfile it references, or a
Compose file with its overrides, in order — it composes the files the way the tools do (Compose `-f` order and
`extends`, multi-stage Dockerfiles, a named vendor's documented default as the lowest layer) and reports the
effective isolation posture in five classes.

| Class | What it finds | Severity |
|---|---|---|
| **S1** | Metadata-endpoint reachability (host networking; self-hosted only) | High |
| **S2** | Env-secret leakage into the session | High |
| **S3** | Egress default posture (fires only on an isolation claim) | High |
| **S4** | Inter-session persistence | Medium |
| **S5** | Privileged defaults (privileged, dangerous caps, docker socket, root, `seccomp`/`apparmor:unconfined`, `no-new-privileges:false`) | Critical |

Each class is `PASS`, `FINDING`, `INDETERMINATE` or `NOT_APPLICABLE`. A `FINDING` that a lower layer isolated and a
higher layer weakened carries a `composition_regression` naming both files (`isolated_by`, `weakened_by`).
`INDETERMINATE` means IsoCheck did not decide the class (for example, egress is restricted by a firewall script that
a lifecycle command runs: IsoCheck does not read scripts). `PASS` means no finding was in the configuration facts;
neither `PASS` nor `INDETERMINATE` says the sandbox is safe. IsoCheck reports configuration facts and documented
defaults only — it does not run anything, probe a running sandbox or say whether an escape is possible.

## Free and paid

| | Free | Paid |
|---|---|---|
| `mode` | `scan` only. `diff` and `org` run as a report-only scan (see "Modes") with a warning | `scan`, `diff`, `org` |
| What is checked | Every target of the working tree, every class (S1–S5 and `composition_regression`) | The same |
| Verdict JSON | **Written** (`<out-dir>/reports/<n>.json`, one per target) | The same |
| Exit code | The detector's gate: fails on a `FINDING` at or above `fail-severity` (see "Exit codes") | `scan`: the same. `diff`, `org`: their own gates |
| Job summary and annotations | Yes | Yes, plus the diff and organisation summaries |
| SARIF 2.1.0, JUnit XML | — | Included |
| Semantic diff (`mode: diff`) | — | **Yes**: did this pull request loosen the isolation posture, and in which file |
| Organisation-wide scan (`mode: org`) | — | **Yes** |

- **Commercial use of the free tier is allowed**: in repositories of companies and other organisations, and for
  commercial work (`EULA.md` §2).
- **You may gate on the free output**: failing a job or blocking a merge on the free exit code, the verdict JSON or
  the annotations is allowed (`EULA.md` §2).
- **Price**: US$240 per GitHub account for 12 months, a single payment that does not renew automatically
  (`LICENSE-PAID-TERMS.md` §5); refund within 14 days (§12). Licence keys are sold through Polar, the merchant of
  record. Buy a licence key:
  <https://buy.polar.sh/polar_cl_Wv8g8vsFFHTPExyv3x4oS1ErvBbsTKUjmg9I021cgqi>
- What you buy is the semantic diff and the organisation-wide scan. SARIF and JUnit come with them and are not sold
  on their own.

## Quick start

Free, on every pull request and push (discovery finds the targets):

```yaml
name: isocheck
on: [push, pull_request]
jobs:
  isocheck:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<pinned commit>
      - uses: NagaYu/isocheck-action@v1
```

With explicit targets (paths relative to the tree root, passed in the order written):

```yaml
      - uses: NagaYu/isocheck-action@v1
        with:
          targets: |
            agent-devcontainer: .devcontainer/devcontainer.json
            stack: compose.yaml compose.agent.yaml
          fail-severity: Medium
```

Paid, semantic diff of a pull request (two checkouts side by side):

```yaml
on: pull_request
jobs:
  isocheck-diff:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<pinned commit>
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          path: base
      - uses: actions/checkout@<pinned commit>
        with:
          path: head
      - uses: NagaYu/isocheck-action@v1
        with:
          mode: diff
          licence-key: ${{ secrets.ISOCHECK_LICENCE_KEY }}
          base-path: base
          head-path: head
```

The default checkout of a `pull_request` event is the merge commit, so `head` is the pull request merged into its
base branch.

Paid, organisation-wide scan of repositories the workflow has already checked out:

```yaml
      - uses: NagaYu/isocheck-action@v1
        with:
          mode: org
          licence-key: ${{ secrets.ISOCHECK_LICENCE_KEY }}
          repos: |
            repos/api
            repos/agent-runner
```

Uploading the paid SARIF to code scanning (an upload step and its permissions) has not been tested on GitHub's
runners, so no upload step is documented here.

## Targets

A **target** is one configuration: a name and an ordered list of files. The detector runs once per target, in its
own process, so that unrelated configurations are never composed together.

**The `targets` input**: one target per line, `name: path [path ...]`. Paths are relative to the tree root and are
passed to the detector in the order written (the Compose `-f` order). Files that a devcontainer.json references (its
Compose files and Dockerfile) are found by the detector; do not list them. Blank lines are ignored. These are input
errors (nothing runs, exit 2): a line without `:`, an empty name, a line without a path, a name used twice, an
absolute path, a path outside the tree. A path cannot contain whitespace. A file that does not exist or cannot be
parsed is that target's input error (see "Exit codes").

**Discovery** (when `targets` is empty), in this order:

1. devcontainer: `.devcontainer/devcontainer.json`, `.devcontainer.json`, and `.devcontainer/<dir>/devcontainer.json`
   (one level down; `<dir>` in name order). Each is one target, named by its path.
2. Compose: the first of `compose.yaml`, `compose.yml`, `docker-compose.yaml`, `docker-compose.yml` at the tree root,
   followed by the first of `compose.override.yaml`, `compose.override.yml`, `docker-compose.override.yaml`,
   `docker-compose.override.yml`, as one target named by its first file. It is not scanned when a devcontainer
   target above already composed every one of its files (recorded as `duplicate`).
3. Names are matched exactly, case included.

**What discovery does not find**:

- **A Dockerfile on its own.** A Dockerfile alone cannot express egress, so any isolation wording in it would be an
  S3 finding; it is not discovered. A Dockerfile that a devcontainer.json builds is included through that target. To
  check a Dockerfile on its own, list it in `targets`.
- Compose files with other names or outside the root (for example `compose.agent.yaml`, `deploy/compose.yaml`), and
  devcontainer.json files deeper than one level. List them in `targets`.

**Limits**: at most 20 targets per tree (discovered or listed); the rest are recorded as not scanned (`over-limit`).
No target at all: the summary says so and the step exits 0.

## Modes

| `mode` | Free | Paid |
|---|---|---|
| `scan` (default) | The tree at `path` (default: the workspace) | The same, plus SARIF and JUnit |
| `diff` | A report-only scan of the head tree (`head-path`, else `path`) | The semantic diff of `base-path` and `head-path` |
| `org` | A report-only scan of the working tree | Every repository listed in `repos` / `repos-file` |

A **report-only scan** writes the same verdicts, summary and annotations, but `FINDING` and `INDETERMINATE` do not
fail the step (exit 0); input errors still do (exit 2). The diff falls back to a report-only scan rather than to the
scan's gate because the diff gate fails only a pull request that loosens the isolation posture; switching to the
scan's gate instead would suddenly fail CI on findings that were already there.

### Semantic diff (paid)

`base-path` and `head-path` are two checkouts side by side (for example `base/` and `head/`; nested or identical
directories are an input error). Each tree is scanned with its own root as the working directory, with the same
`analyzed_at` and the same bundled snapshots, and targets are paired by name. With `targets`, a file that is missing
from one tree is left out on that side and recorded in `files_change`. A target found in one tree only (without
`targets`; or with `targets`, none of whose files is in the other tree) is `target-added` or `target-removed`. The diff is written to `<out-dir>/isocheck-diff.json`
(`isocheck.diff/v1`); it is computed from the two verdict JSON documents only.

Per target and class:

| Change | When |
|---|---|
| `regression` | The class went up in the order `PASS` < `INDETERMINATE` < `FINDING` |
| `improvement` | It went down |
| `unordered` | Either side is outside that order (for example `NOT_APPLICABLE`, or no verdict) |
| `claim-withdrawn` | S3 went down because an isolation claim was removed while egress did not get more isolated: the pull request may have silenced S3 by deleting the word, not by closing egress. Shown first in the summary |
| `claim-added` | A class went down only because a claim was added (today S4: a persistence-intent comment) while nothing of that class got tighter. Shown first in the summary |

Per field of the effective posture (even when the class verdict did not change), each change is `loosening`,
`tightening` or `changed_unordered` (a change with no direction, never counted as a tightening). Loosenings name the
file and key that set the new value when the verdict records it.

| `fail-on` (diff) | Fails (exit 1) when |
|---|---|
| `loosening` (default) | A class `regression` to `FINDING`, or a loosening, in a class at or above `fail-severity` |
| `regression` | A class `regression` to `FINDING` at or above `fail-severity` |
| `any-change` | Any other change except a tightening or an improvement (the notes below still apply) |
| `none` | Never: report only |

- A `regression` from `PASS` to `INDETERMINATE` is a warning; it fails only with `indeterminate: fail`.
- `claim-withdrawn` is a warning unless `fail-on-claim-withdrawn: true`; `claim-added` is a warning unless
  `fail-on-claim-added: true`.
- A dangerous capability that the head's S5 does not grade (the firewall exemption of SPEC S5 A1) is reported as a
  loosening but not counted by the default gate.
- The head's SARIF results carry `baselineState` (`new`, `unchanged`, `updated`).

### Organisation-wide scan (paid)

The Action never clones or fetches: list the repositories your workflow has already checked out, as paths relative
to the workspace, in `repos` (one per line) and/or `repos-file` (a file in the workspace, one path per line, blank
lines and lines starting with `#` skipped). Repositories are scanned in path order, at most `max-repos` (default
100), each with the target rules above (a `targets` list applies to every repository, and a file a repository does
not have is left out of its target) and the same `analyzed_at`. Two repositories of which one is inside the other
are an input error (exit 2). An entry that cannot be scanned is recorded and the others go on:

| Reason | When |
|---|---|
| `absolute-path` | The path is absolute; give it relative to the workspace |
| `outside-workspace` | The path resolves outside the workspace |
| `not-a-directory` | The path is not a directory (not checked out?) |
| `unreadable` | The directory could not be read |
| `duplicate` | The same repository is listed more than once; scanned once |
| `no-target` | No target by the discovery rules or the `targets` input |
| `over-max-repos` | Over the `max-repos` limit; not scanned |

The result is `<out-dir>/isocheck-org.json` (`isocheck.org-scan/v1`). The summary lists the targets with an S3
`FINDING` first (the first 20, then how many more).

| `fail-on` (org) | Fails when |
|---|---|
| `none` (default) | Never: an organisation scan is an inventory, so it reports only |
| `finding` | Any target would fail a single scan (see "Exit codes"); the heaviest code is returned |

## Inputs

| Input | Tier | Default | Meaning |
|---|---|---|---|
| `mode` | both | `scan` | `scan` \| `diff` \| `org` (see "Modes") |
| `licence-key` | both | empty | The licence key, from a secret. Empty = free tier. Not used on a pull request from a fork (always free) |
| `path` | both | empty (the workspace) | `scan` (and `diff` without `head-path`): the tree to check, relative to the workspace (an absolute path, or a symlink, must lead inside the workspace) |
| `targets` | both | empty (discovery) | One target per line, `name: path [path ...]` (see "Targets") |
| `fail-severity` | both | `High` | The lowest severity of a `FINDING` that fails the run: `Critical` \| `High` \| `Medium` \| `Low` |
| `indeterminate` | both | `warn` | `warn`: a target whose worst result is `INDETERMINATE` passes with a warning. `fail`: the Action exits 3 |
| `analyzed-at` | both | empty (the UTC date at the start of the run) | `YYYY-MM-DD`, the date every detector run is given; the same for base and head and for every repository |
| `out-dir` | both | empty (`$RUNNER_TEMP/isocheck-out`) | Where the verdict JSON and the paid files are written; relative to the workspace (an absolute path, or a symlink, must lead inside the workspace or `$RUNNER_TEMP`) |
| `base-path` | paid | empty | `diff`: the base checkout, relative to the workspace (required; must lead inside the workspace) |
| `head-path` | both | empty (`path`) | `diff`: the head checkout, relative to the workspace (must lead inside the workspace) |
| `repos` | paid | empty | `org`: the checked-out repositories, one path per line |
| `repos-file` | paid | empty | `org`: a file in the workspace listing repository paths; pooled with `repos` |
| `max-repos` | paid | `100` | `org`: scan at most this many repositories (a whole number of 1 or more) |
| `fail-on` | paid | empty (`diff`: `loosening`; `org`: `none`) | The gate of `diff` or `org` (see "Modes") |
| `fail-on-claim-withdrawn` | paid | `false` | `diff`: `true` also fails on `claim-withdrawn` |
| `fail-on-claim-added` | paid | `false` | `diff`: `true` also fails on `claim-added` |
| `on-licence-loss` | both | `free` | `free`: when the licence is lost, the run keeps the free meaning of its exit code. `fail`: the step exits at least 1 |
| `on-input-error` | both | `fail` | `fail`: a target's input error (detector exit 2, or the detector stopped on the target's files without a verdict) fails the step with 2. `warn`: a warning and 0 |
| `on-error` | both | `warn` | `warn`: an internal error of the wrapper (including a detector that could not be started) is a warning and the step exits 0. `fail`: exit 2. It never covers a detector that ran and stopped on your files: that is an input error |

- Values are matched exactly (`High`, not `high`). An invalid value of an input marked "both" is an input error in
  either tier (nothing is scanned, exit 2).
- Inputs marked "paid" are ignored by the free tier. In the paid tier they are checked when their mode runs: an
  invalid `fail-on`, `fail-on-claim-withdrawn`, `fail-on-claim-added` or `max-repos` is then an input error.

## Outputs

| Output | Tier | Value |
|---|---|---|
| `licence-state` | both | The licence state of this run (see "Licence states"); empty if the licence step's result could not be read (the run is then free) |
| `exit-code` | both | The heaviest detector exit code over all targets (2 > 1 > 3 > 0), before `indeterminate` and `on-input-error` are applied; 2 when nothing ran (invalid input, bundle mismatch) |
| `report-paths` | both | The paths of the verdict JSON files, one per line |
| `analyzed-at` | both | The `analyzed_at` date every detector run was given |
| `finding-count` | both | The number of `FINDING` class verdicts over all targets |
| `indeterminate-count` | both | The number of `INDETERMINATE` class verdicts over all targets |
| `sarif-path` | paid | `scan`, `diff`: the path of `isocheck.sarif` |
| `junit-path` | paid | `scan`, `diff`: the path of `junit.xml` |
| `diff-path` | paid | `diff`: the path of `isocheck-diff.json` |
| `org-path` | paid | `org`: the path of `isocheck-org.json` |
| `loosening-count` | paid | `diff`: the number of loosening entries |
| `gate` | paid | `diff`, `org`: `pass` \| `fail` (empty in `scan`, and when the gate could not be evaluated) |

In the free tier the outputs marked "paid" are empty. In the paid tier an output that does not apply to the mode is
empty.

## Exit codes

`scan` (free and paid). Each target's detector exit code is first given the meaning the inputs ask for:

| Detector (per target) | Action |
|---|---|
| `0` | `0` |
| `1` (a `FINDING` at or above `fail-severity`) | `1` |
| `3` (`INDETERMINATE` only) | `indeterminate: warn` (default): `0` and a warning. `indeterminate: fail`: `3` |
| `2` (input error: unreadable, unknown format, cannot be parsed, a file or reference outside the tree), or the detector stopped on the target's files without a verdict (a crash) | `on-input-error: fail` (default): `2`. `on-input-error: warn`: `0` and a warning |
| no verdict because the detector could not be started (an internal error) | `on-error: warn` (default): `0` and a warning. `on-error: fail`: `2` |

The step returns the heaviest over all targets, in the order **2 > 1 > 3 > 0**. Before any target runs:

- the bundled files do not match `vendor/MANIFEST.json`: **2**, the detector is not run (`on-error` does not apply);
- an invalid input (the `targets` syntax, an unknown value, an unusable `path` or `out-dir`, a `path`,
  `head-path`, `base-path` or `out-dir` that leads outside where it may be): **2**.

> **A configuration that crashes the detector fails the step.** Before `v1.0.2`, a target whose files made the
> detector stop without a verdict counted as an internal error, so with the default `on-error: warn` the step passed
> even when the same configuration had a `FINDING`. It is now an input error of that target (`2` by default; a
> warning only with `on-input-error: warn`). In a paid `diff` the step exits `2`; the `gate` output is computed from
> the targets that have a verdict and can still say `pass`, so use the step's exit code, not `gate` alone.

Other modes:

- A report-only scan (`diff` or `org` in the free tier): `1` and `3` become `0`; input errors keep their meaning.
- Paid `diff`: `0` the gate passed (or `fail-on: none`), `1` the gate was hit, `2` an input error (of the Action's
  inputs, or of a head target with `on-input-error: fail`). An input error of a base target is a warning only: the
  pull request did not bring it.
- Paid `org`: `fail-on: none` gives `0`; `fail-on: finding` gives the single scan's code over every target. An input
  error of the Action (for example nested repositories) is `2`.
- **Losing the licence**: with `on-licence-loss: fail`, a run whose state is `FREE_INVALID` or `FREE_EXPIRED` exits
  at least `1` (an input error keeps `2`), in any mode. With the default `free`, `scan` keeps its free exit code (the
  free tier has a gate too, so CI results do not change), and `diff` and `org` become a report-only scan.

> **What `indeterminate: warn` lets through.** With the default, every target whose worst result is
> `INDETERMINATE` passes with a warning. That covers more than a firewall that a lifecycle script runs: it also
> covers **a referenced file that was not supplied** (for example an override file a devcontainer.json names but the
> tree does not have) and **a stale vendor snapshot** (every run from 2027-03-19 that binds a vendor; see
> `SNAPSHOTS.md`). If any of these must fail your CI, set `indeterminate: fail`.

## Licence states

| `licence-state` | Tier | When |
|---|---|---|
| `FREE_NO_KEY` | free | `licence-key` is empty, or the run is for a pull request from a fork (GitHub does not pass secrets to such runs) |
| `FREE_INVALID` | free | The licence service said the key is not valid (not found, revoked or disabled), or the key does not have the shape of a licence key (1 to 128 characters of `A`–`Z`, `a`–`z`, `0`–`9`, `-` and `_`, after surrounding whitespace is removed); then nothing is sent and no cache is used |
| `FREE_EXPIRED` | free | The licence expired and its 14-day grace period has ended |
| `FREE_UNCONFIGURED` | free | This build of the Action has not been set up for sale: every run is free whatever key is given, and nothing is sent |
| `PAID_CACHED` | paid | A confirmation of the same key less than 24 hours old was found in the cache; no request was made |
| `PAID_VERIFIED` | paid | The licence service confirmed the key on this run |
| `PAID_EXPIRY_GRACE` | paid | The licence expired less than 14 days ago |
| `PAID_UNVERIFIED` | paid | The licence service could not be reached, its answer could not be read, or it refused the request with an answer other than "not found" (see "Fail-open"), and nothing known says the licence has expired (fail-open) |

- **Expiry notice**: from 30 days before the expiry date, the summary says when the licence expires. Licences do not
  renew: buy a new key and replace the secret.
- **Grace period**: for 14 days after the expiry date the paid features stay on, with a warning on every run; then
  the run is free (`FREE_EXPIRED`). The grace period is a courtesy and does not extend the licence.
- **Fail-open**: when the licence service does not answer (network failure, timeout, rate limit, server error),
  its answer cannot be read, or it refuses the request with anything other than its documented "not found" answer
  (for example HTTP 400, 401, 403, 413 or 422, a redirect, or a 404 of another shape: such answers are not about
  the key, which has already been checked for shape), the run stays paid (`PAID_UNVERIFIED`) with a warning instead
  of failing your CI. The summary says whether the cause was "no answer in time" or "a problem on the Action's side
  (not your key)". After the licence service has answered that the key is not valid, a failure to record that answer
  in the cache does not change it.
- **An Action that is not set up for sale** (`FREE_UNCONFIGURED`) never fails open: fail-open is a courtesy to a
  configured Action that cannot reach the service, not a way to open the paid features without one.

## Data, the network and the cache

- **The detector** reads only the files of your tree (the directory given by `path`, `head-path` or `base-path`,
  or one repository in `org`). A target file or a reference (`dockerComposeFile`, `dockerFile`, Compose
  `extends.file`) that leads outside the tree, by `..`, an absolute path or a symlink, is not read: the target is an
  input error ("outside the input tree"). Whether such a path exists is still looked up. It makes no network request and reads no clock: the Action
  always passes it the date (`--analyzed-at`) and the bundled snapshots (`--snapshots`), so a `snapshots/` directory
  in your repository is never used.
- **Without a licence key** (and on every run of a build that is not set up for sale) the Action's own code makes no
  network request and uses no cache. `actions/setup-python`, which the Action uses, may download Python onto the
  runner.
- **With a licence key**, once per run whatever the mode, the licence step sends one request (up to 3 attempts, 30
  seconds in all) to `https://api.polar.sh/v1/customer-portal/license-keys/validate` with exactly three values: the
  key, the organisation id and the benefit id of this Action (public identifiers, set in `wrapper/licence_config.py`).
  No target, file name, verdict or repository name is sent. From the answer only the status, the benefit id and the
  expiry time are read.
- **The cache**: a record of the last answer is kept with `actions/cache` under the key
  `isocheck-lic-v1-<first 32 hex digits of sha256(provider, organisation id, key)>-<UTC date>`, for 24 hours. It holds
  the key's sha256, the state, the answer and its times; never the key. The summary shows the state, the expiry date
  and the first 8 hex digits of the key's hash.
- **Files on the runner**: the verdicts and the paid files are written to `out-dir` (default
  `$RUNNER_TEMP/isocheck-out`) and stay there for later steps; the Action does not upload them. Its working directory
  and the cache directory are removed at the end of the step.

What the merchant of record (Polar) itself records about a validation is governed by Polar's own terms and privacy
notice; it has not been checked for this README.

## Files written

| Path (under `out-dir`) | Tier | Content |
|---|---|---|
| `reports/<n>.json` | both | The verdict JSON of target `n` (1-based, in the order the targets ran); in `diff`, the head tree's |
| `isocheck.sarif` | paid | SARIF 2.1.0 (`scan`, `diff`) |
| `junit.xml` | paid | JUnit XML (`scan`, `diff`) |
| `reports/base/<n>.json` | paid | `diff`: the base tree's verdicts |
| `isocheck-diff.json` | paid | `diff`: `isocheck.diff/v1` |
| `reports/org/<i>/<n>.json` | paid | `org`: repository `i` (in path order), target `n` |
| `isocheck-org.json` | paid | `org`: `isocheck.org-scan/v1` |

Files of these names left by an earlier run are removed first; nothing else in `out-dir` is touched, except that a
symlink named `reports`, `reports/base`, `reports/org` or `reports/org/<i>` is removed (the link only) and replaced by
a directory. Every file is written through a new temporary file next to it and then renamed, so a symlink planted in
`out-dir` is never written through.

**`reports/<n>.json` is the same bytes as the public command line** (for a tree whose files and references stay
inside it; see "Data") run at the tree root on the same files:
`python3 -m isocheck <files…> --json --analyzed-at <D> --fail-severity <L> --snapshots <the bundled snapshots>`,
whatever the licence state, the key, the mode, the network or the time of day, and whatever the runner's operating
system: on Windows it is the bytes the public command line prints on Linux and macOS (see "How the Action runs").
No licence information is ever written into a verdict, a diff or an organisation scan.

SARIF has one rule per class (`IC-S1` … `IC-S5`); JUnit has one test suite per target and one test case per class. A
SARIF result's line is found by searching the
file the verdict names for the key of its locator (a deterministic estimate, recorded as
`properties.location_method`); the file is read only when its sha256 is the one the verdict records.

## How the Action runs

- A composite Action. Python 3.12 is set up by `actions/setup-python` (pinned) without changing the job's
  environment; the wrapper uses the standard library only.
- Before anything else the bundle is checked against `vendor/MANIFEST.json`.
- The detector runs once per target in its own process, with **the tree root as the working directory** (so the
  paths in the verdict are written as you would write them at the root), started as
  `python -E -s -B -X utf8 -c <launcher>`: the launcher puts the bundled code first on the import path and never the
  tree, so a `yaml.py` or `isocheck/` in your repository is never imported, and no `.pyc` file is written.
- Windows runners: the Action runs Python in UTF-8 mode (`-X utf8`) and the launcher sets the detector's output to
  LF line endings, so the verdict JSON and the other files are the same bytes on Windows as on Linux and macOS (UTF-8,
  LF). The public command line run directly on Windows is different: its output is in the system code page
  (cp1252) with CRLF line endings, and a verdict with a character outside that code page can stop it with an error
  (its exit code is still 1, so a CI step running it still fails). The Action's verdict JSON is therefore byte
  identical to the public command line's output on Linux and macOS, not to its output on Windows.
- The launcher also refuses, after the detector is imported, to open or list any path whose real path is outside
  the tree, the bundled code and the Python installation (a Python audit hook); the detector reports such a path as
  an input error. The detector's code is unchanged.
- When a target has no verdict, the detector's error output is shown in a log group. Each line is cleaned first:
  control characters become U+FFFD, and `::` and `##[` are broken up (`: :`, `# #[`), so that nothing in your files
  can be taken by the runner as a workflow command. Text from your files in annotations has control and
  bidirectional characters replaced the same way; in the job summary, a zero-width space also goes after `@`, after
  `:` (before a letter, a digit or `/`) and after `www`, so that it shows no link, mention or emoji made from it.
- The detector always gets `--json`, `--snapshots <bundled snapshots>`, `--analyzed-at` and `--fail-severity`, and
  never `--indeterminate`: the Action decides what an `INDETERMINATE` means (`indeterminate`).
- Only the wrapper reads the clock (the default `analyzed-at`, and the licence step's dates) and only the licence step
  uses the network.

Runners this version (`v1.0.2`) has been run on: GitHub's hosted `ubuntu-latest`, `windows-latest` and
`macos-latest`, with the Python 3.12 that `actions/setup-python` installs there (3.12.16 on Linux, 3.12.10 on Windows
and macOS), on 2026-12-20. On all three the verdict JSON was byte-identical to the public command line's output on
Linux and macOS, and every output was byte-identical with the network blocked. On all three, a configuration that
crashes the detector, a file whose text puts `##[` into the detector's error output, and a reference outside the tree
each failed the step with an input error (`2`). Locally the outputs were also byte-identical on macOS (arm64) with
Python 3.10 to 3.13.

## Limits

- IsoCheck judges configuration facts and documented defaults. It is not an escape test, a runtime monitor or a probe
  of a running sandbox; a `PASS` is not a statement that anything is safe.
- Three formats only: Compose, Dockerfile and devcontainer.json. The contents of scripts (including firewall scripts),
  calls to a vendor's SDK and Kubernetes manifests are not read.
- A Dockerfile on its own is not discovered (see "Targets").
- The vendor snapshots are frozen at 2026-11-18 and go stale on 2027-03-19 (`SNAPSHOTS.md`).
- GATE 2 for this detector is FAIL (v5); see above.
- The Action's code is public; the limits of the free tier are set by `EULA.md`, not by technical means.
- Contact for questions and reports: isocheck@icloud.com.

## Licences

- `EULA.md` — the terms for using the Action without a paid licence key (the free tier), including commercial use.
- `LICENSE-PAID-TERMS.md` — the terms of the paid licence.
- `SNAPSHOTS.md` — the bundled vendor snapshots, which the paid terms refer to.
- `THIRD_PARTY.md` — bundled and used third-party material (PyYAML, the GitHub Actions, the quoted vendor text).
- `vendor/LICENSE` — a record copy of the public IsoCheck repository's licence. That licence permits evaluation only;
  running the detector inside this Action is permitted by `EULA.md` and `LICENSE-PAID-TERMS.md`, not by it.
