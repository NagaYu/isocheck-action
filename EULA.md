# IsoCheck Action — Free Use Licence

> This licence applies to the IsoCheck Action published in `NagaYu/isocheck-action`, from its first published
> version, `v1.0.0`.
>
> The public IsoCheck repository's `LICENSE` (a record copy is in `vendor/LICENSE`) permits evaluation only and
> forbids production and commercial use without the copyright holder's prior written permission. **This document is
> the whole of the permission to run the Action, and the detector bundled in it, without a paid licence key.** It
> does not change the public repository's `LICENSE`.
>
> This licence has not been reviewed by a lawyer, and nothing in it is legal advice.

Copyright (c) 2026 NagaYu. All rights reserved.

## 1. What this licence is for

This licence applies when you use the IsoCheck GitHub Action (`NagaYu/isocheck-action`, here "the Action")
without a valid paid licence key ("the free tier"). The Action includes:

- the IsoCheck detector bundled in `vendor/isocheck/` ("the bundled detector");
- the vendor snapshots bundled in `vendor/snapshots/` (`SNAPSHOTS.md`);
- PyYAML, bundled in `vendor/yaml/`, which is third-party software under its own MIT licence (`THIRD_PARTY.md`); this
  licence does not restrict what PyYAML's licence allows.

Use with a valid paid licence key is governed by `LICENSE-PAID-TERMS.md`.

## 2. What you may do

1. You may run the Action, unmodified, as a step of GitHub Actions workflows in any repository, free of charge.
2. **Commercial use is included.** You may use the free tier in repositories owned by companies and other
   organisations, in private repositories and for commercial work.
3. **You may gate on the free tier's output.** You may let the Action's exit code fail a job, block a merge or stop a
   deployment, and you may read the verdict JSON files, the annotations, the job summary and the step outputs with
   other tools, keep them and act on them.
4. The bundled detector may be run only by the Action itself, as part of a run of the Action. This licence does not
   permit starting the bundled detector, or any copy of it, in any other way.

## 3. What you may not do

- Turn on a paid feature (`mode: diff`, `mode: org`, SARIF, JUnit) without a valid paid licence key, for example by
  changing the Action, its licence check, its configuration or its cache records, or by running a changed copy.
- Run the bundled detector outside the Action, or use the public IsoCheck command line (`python3 -m isocheck`) in
  production, in your own workflows or for commercial purposes. Outside the Action the public repository's `LICENSE`
  applies, and it permits evaluation only.
- Copy the bundled detector or the snapshots out of the Action, or redistribute the Action, the bundled detector or a
  changed version of them, beyond what GitHub's own features for public repositories do.
- Remove or change copyright, licence or attribution notices, including `vendor/LICENSE` and the notices in
  `THIRD_PARTY.md`.

The Action's code is public and these limits are not enforced by technical means; they are conditions of this
licence.

## 4. Ownership

This is a licence to use, not a sale. The Action, the bundled detector, the snapshots and the documents in this
repository remain the copyright holder's; no ownership or other right passes to you except the permission in §2.
Every right not expressly granted is reserved.

The snapshots contain verbatim quotations from vendors' documentation, with their URLs (`SNAPSHOTS.md`). The quoted
text belongs to the respective vendors, and this licence grants nothing in it.

## 5. Data

- In the free tier the Action's own code sends nothing anywhere: it makes no network request and uses no cache. It
  works on the directory tree given by `path` (by default the workspace): the bundled detector judges the files there
  (and itself makes no network request and reads no clock), and the Action writes the verdict JSON files to `out-dir`
  on the runner, the job summary, the annotations and the step outputs, and removes its working directory at the end
  of the step. (Installing Python 3.12 on the runner is
  done by `actions/setup-python`, which may fetch it over the network.)
- If a licence key is given, the Action's licence step sends exactly three values — the key, the Action's
  organisation id and its benefit id — to the licence service (Polar), once per run, and keeps a record of the answer
  in the workflow's cache under a hash of the key (never the key). Nothing about your repository is sent. Details:
  `README.md` ("Data, the network and the cache") and `LICENSE-PAID-TERMS.md` §9.
- A build of the Action whose licence-service identifiers are not set sends nothing, even when a key is given.

## 6. No warranty; limitation of liability

THE ACTION, THE BUNDLED DETECTOR AND THE SNAPSHOTS ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING ANY WARRANTY OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE OR NON-INFRINGEMENT.

**What a verdict is.** A verdict is computed from the configuration facts in your files and from vendors' documented
defaults as captured on 2026-11-18. It is not an observation of a running sandbox, and it says nothing about whether
an escape is possible. `PASS` means no finding was present in those facts; `INDETERMINATE` means the class was not
decided. Neither means that anything is safe. Verdicts can be wrong or incomplete.

**The detector's gate record.** The bundled detector failed its sealed GATE 2 (holdout v5: FAIL). The defect behind
that failure was fixed in version 1.1.0 and GATE 2 was not run again. The record is in `README.md` ("GATE 2 for this
version").

TO THE EXTENT THE LAW ALLOWS, THE COPYRIGHT HOLDER IS NOT LIABLE FOR ANY CLAIM, DAMAGE OR OTHER LIABILITY ARISING FROM
OR IN CONNECTION WITH THE ACTION, ITS OUTPUT OR ITS USE, INCLUDING A DECISION TO PASS OR FAIL A BUILD ON ITS OUTPUT.

## 7. When this licence ends

This licence ends automatically, without notice, if you do anything §3 does not allow. When it ends you must stop
using the Action. Later versions of the Action may be offered on other terms, or without a free tier.

## 8. GitHub Marketplace

The Action is not listed on GitHub Marketplace.

## 9. Contact

Questions and reports: the contact page that the public repository's `LICENSE` gives
(https://nagayu-portfolio.nagayu.workers.dev/en).
