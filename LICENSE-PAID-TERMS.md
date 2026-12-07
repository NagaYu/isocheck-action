# IsoCheck Action — Paid Licence Terms

> These terms apply to licence keys for the IsoCheck Action published in `NagaYu/isocheck-action`, from its first
> published version, `v1.0.0`. Written from the outline in the design (§11, items 1 to 10); every item of that outline
> is a section below, marked "(outline item n)".
>
> These terms have not been reviewed by a lawyer, and nothing in them is legal advice.

Terms version: 1, published with the IsoCheck Action `v1.0.0`.

## 1. Parties, acceptance and definitions

1.1 The parties are IsoCheck's copyright holder ("we") and the person or organisation that
buys a licence key ("you"). You accept these terms when you buy a licence key at checkout. The checkout
is run by a merchant of record (Polar), which sells the key to you on our behalf.

1.2 In these terms:

- **"The Action"** is the IsoCheck GitHub Action, version 1.x (`NagaYu/isocheck-action`).
- **"The bundled detector"** is the IsoCheck detector bundled in the Action (`vendor/isocheck/`), version 1.1.x, as
  identified by the commit and the file hashes recorded in `vendor/MANIFEST.json`.
- **"The snapshot set"** is the set of four vendor snapshots bundled in the Action (`vendor/snapshots/`), captured
  on 2026-11-18 and listed in `SNAPSHOTS.md`.
- **"Licence key"** is the key you receive on purchase, valid for the Action's licence-service organisation and
  benefit (as set in the Action's `wrapper/licence_config.py`; product "IsoCheck CI Licence (12 months)").
- **"The account"** is the one GitHub account (a user or an organisation) the licence is for.
- **"Paid features"** are the semantic diff (`mode: diff`), the organisation-wide scan (`mode: org`), and SARIF 2.1.0
  and JUnit XML output, as described in `README.md`.

## 2. Licence grant

For the term (§5), we grant you a non-exclusive, non-transferable licence to run the Action, unmodified, with the
licence key, in GitHub Actions workflows of the account's repositories, with the paid features on, including for
commercial purposes. The bundled detector may be run only by the Action. Everything `EULA.md` allows in the free tier
stays allowed.

## 3. What the verdicts cover (outline item 1)

3.1 The verdicts of the Action 1.x are verdicts of **the bundled detector 1.1.x with the snapshot set** (captured
2026-11-18). They follow the semantics of the IsoCheck SPEC as amended (Amendments A1 and A2), in the version that
the bundled detector implements.

3.2 Three file formats are covered: Docker Compose, Dockerfile and devcontainer.json. Out of scope: the contents of
scripts (including firewall scripts run by lifecycle commands), calls to a vendor's SDK, Kubernetes manifests, and any
format not listed.

3.3 A snapshot becomes stale 120 days after its capture date. From `analyzed_at` 2027-03-19, a class decided by the
snapshot set is reported as `INDETERMINATE`, as the bundled detector does. We do not promise to capture or ship newer
snapshots; vendors' documentation after 2026-11-18 is not covered.

3.4 A licence covers the version of the Action you run within the term. A later Action that bundles a different
detector minor version or a different snapshot set may come with changed terms (§16).

## 4. What a verdict means (outline item 2)

A verdict is a computation from the configuration facts in your files and from the vendors' defaults as documented in
the snapshot set. It is not an observation of a running sandbox. `INDETERMINATE` means the class was not decided;
`PASS` means no finding was present in those facts. Neither means that a sandbox is safe, and no verdict says whether
an escape is possible.

## 5. The licence unit and the term (outline item 3)

5.1 One licence key is for **one GitHub account** and its repositories, for **12 months** from purchase. The price is
US$240, paid once. **The licence does not renew automatically**: to continue, buy a new licence key.

5.2 The 30-day expiry notice, the 14-day grace period after expiry, the 24-hour cache and the paid behaviour when the
licence service cannot be reached (fail-open) are courtesies of the implementation. They do not extend the term and
may change in later versions.

5.3 The organisation-wide scan may be run only on repositories of the account.

5.4 Auditing a third party's configuration (a one-off audit with a human-written report) is not part of this licence;
it is offered under a separate contract.

## 6. Restrictions

You may not: share the licence key with, or use it for, another account; circumvent or change the licence check, its
cache records or the Action in order to turn paid features on; run the bundled detector outside the Action, or use
the public IsoCheck command line in production; copy the bundled detector or the snapshot set out of the Action or
redistribute them; remove copyright, licence or attribution notices.

## 7. Fixes (outline item 4)

7.1 You may report false findings and missed findings. We decide whether and when to fix them; no fix and no time for
one is promised.

7.2 A fix to the detector is first released in the public IsoCheck repository, and only then bundled into a new
version of the Action.

7.3 **The detector's gate record.** The bundled detector failed its sealed GATE 2 on holdout v5 (clean
false-positive rate 0.06 against a 0.05 limit; recall 1.00 for every class). **The GATE 2 record of this detector is
FAIL (v5).** The one defect behind that failure (the firewall-command match) is **fixed in version 1.1.0**, the version
bundled in the Action. **GATE 2 was not run again** after the fix; the fix was checked by unit tests and by re-running
already-used holdouts as regression benches, which is not a gate result. `README.md` ("GATE 2 for this version") has
the full record.

## 8. Security vulnerabilities (outline item 5)

The Action reads configuration files that may come from untrusted sources (for example pull requests). A parser
fault in the bundled detector or the wrapper — an uncaught exception, excessive use of memory or time, or reading
outside the tree — is treated as a vulnerability. No private channel for reporting vulnerabilities has been set up;
report them through the contact in `EULA.md` §9. No response time is promised.

## 9. Data

9.1 With a licence key, once per run, the Action sends the licence key, the Action's organisation id and its benefit
id to the merchant of record's licence-validation service. Nothing else is sent: no repository name, target, file
name, file content or verdict.

9.2 The Action keeps a record of the last answer in the workflow's cache for 24 hours, under a hash of the key; the
key itself is not stored. The job summary shows the licence state, the expiry date and the first 8 hex digits of the
key's hash.

9.3 What the merchant of record itself records about each validation is governed by its own terms and privacy
notice; we have not checked it for these terms.

## 10. No warranty (outline item 6)

THE ACTION, THE BUNDLED DETECTOR AND THE SNAPSHOT SET ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING ANY WARRANTY OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE OR NON-INFRINGEMENT. A verdict is
a computation from configuration facts and documented defaults (§4); it can be wrong or incomplete.

## 11. Limitation of liability (outline item 7)

TO THE EXTENT THE LAW ALLOWS, OUR TOTAL LIABILITY ARISING FROM OR IN CONNECTION WITH THE LICENCE, THE ACTION OR ITS
OUTPUT IS LIMITED TO THE AMOUNT YOU PAID FOR THE LICENCE KEY CONCERNED, AND WE ARE NOT LIABLE FOR INDIRECT OR
CONSEQUENTIAL LOSS, INCLUDING LOSS ARISING FROM A DECISION TO PASS OR FAIL A BUILD ON THE ACTION'S OUTPUT.

## 12. Refunds (outline item 8)

Within **14 days** of purchase you may ask for a full refund, for any reason. When the refund is made, the licence
key is revoked, and the Action then runs in the free tier with it. How a refund is requested through the merchant
of record, and the revocation of the key on a refund, have not been tested.

## 13. Termination (outline item 9)

We may end the licence, without refund, if you break §6 — in particular by circumventing the licence check, sharing
the licence key with another account, or running the bundled detector or the public command line in production
outside the Action. When the licence ends, the paid features stop and `EULA.md` alone applies.

## 14. Third-party material (outline item 10)

- PyYAML 6.0.3 is bundled under its MIT licence (`THIRD_PARTY.md`, `vendor/yaml/LICENSE`).
- The snapshot set quotes vendors' documentation verbatim, with URLs. The quoted text belongs to the vendors; these
  terms grant nothing in it.

## 15. Governing law and venue

These terms are governed by the laws of Japan.

## 16. Changes; entire agreement

We may publish new versions of these terms for later versions of the Action; a licence key bought under one version
of the terms keeps that version for its term. These terms, `EULA.md` and the merchant of record's purchase terms are
the whole agreement about the paid licence.
