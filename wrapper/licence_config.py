"""The MoR constants the Action is built with (BUSINESS-PHASE1-DESIGN.md §9.1, §12.2; T-4, T-11).

Provenance: copied from RepoGrant `../RepoScope/action/wrapper/licence_config.py` at RepoScope commit
ca8a8ae8a917bf51f7e589d6f784a114dbebb187 (last change to the file: 15828bb; file sha256
7c7ed013da408a273dd1b25cfe741066e428f69f289995ff089cf6ecf50f67bf), itself copied from FlagParity. Adapted for
IsoCheck: this docstring and the two identifiers, which are IsoCheck's own (set by IsoCheck's T-11, 2026-12-06).
The code is otherwise RepoGrant's (tests/test_t4_licence.py T4Copy).

This module is the only place the verification endpoint and the public Polar identifiers are set. They are
constants of the build: no Action input and no environment variable changes them (FP J-48). The only endpoint
wired in is Polar production; the sandbox was T-10's measurement only.

ORGANIZATION_ID and BENEFIT_ID are IsoCheck's own in Polar production (P-8: a Polar organisation separate from
FlagParity's and RepoGrant's; the benefit_id is always sent): the organisation "IsoCheck" and its License Keys benefit
(§12.2 steps 2-4, made by the owner on 2026-12-06). They are public identifiers, not secrets: they ship inside the
public Action.

If either were unset (None) or not a UUID, wrapper.licence.run would give FREE_UNCONFIGURED for any key, with or
without one, and send nothing (§9.1). This is IsoCheck's change from RepoGrant's pre-T-11 behaviour (RG J-37, FP
J-55: MISCONFIGURED -> PAID_UNVERIFIED, so any non-empty key opened the paid tier): fail-open is a courtesy to a
configured Action that cannot reach Polar, not to an Action that has not been set up for sale. The tests keep that
state by setting the identifiers to None in memory, or in a copy of the Action for real processes.

The local tests use test identifiers and point an adapter at a fake server on 127.0.0.1 (tests/polar_fake.py); they
never change this file and never send a request to Polar.
"""
from . import polar

PROVIDER = polar.PROVIDER
BASE_URL = polar.PRODUCTION
ORGANIZATION_ID = "00eea79e-a2da-4e28-b5f8-788608cfd7bd"  # IsoCheck's own Polar organisation (P-8)
BENEFIT_ID = "e2f48d35-9ba9-482f-8253-8836efd08de2"       # IsoCheck's License Keys benefit (§12.2 step 3)


def adapter():
    return polar.PolarAdapter(BASE_URL)


def provider_ref():
    return {"organization_id": ORGANIZATION_ID, "benefit_id": BENEFIT_ID}
