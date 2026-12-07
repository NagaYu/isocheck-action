# Third-party material in the IsoCheck Action

> Third-party material in the IsoCheck Action `v1.0.0` (`NagaYu/isocheck-action`), the first published version. The
> licence text of the bundled PyYAML was read from the bundled file; the two GitHub Actions' licences were re-read at
> their pinned commits on 2026-12-07 (see "Used, not bundled").

## Bundled in this repository

| Path | What | Version and source | Licence |
|---|---|---|---|
| `vendor/yaml/` | PyYAML, pure-Python modules only (17 `.py` files and its `LICENSE`, 18 files); no C extension (`_yaml`) is bundled, so `yaml.__with_libyaml__` is false | 6.0.3, the modules of the PyPI wheel, each checked against the wheel's `RECORD`; the same 18 files as the FlagParity Action's bundle | MIT. Full text in `vendor/yaml/LICENSE` (sha256 `8d3928f9dc4490fd635707cb88eb26bd764102a7282954307d3e5167a577e8a4`): "Copyright (c) 2017-2021 Ingy döt Net", "Copyright (c) 2006-2016 Kirill Simonov" |
| `vendor/isocheck/` | The IsoCheck detector 1.1.0 (18 files) | The `isocheck/` tree `eb67cda3` of the development repository's commit `42e0de48`: the detector measured by GATE 2 v5 (tree `fab9cce5`) with exactly two files changed (`epm.py`: the firewall-command fix; `version.py`: 1.1.0). The same tree is the public repository's `v1.1.0` tag | Not third-party: proprietary, all rights reserved (`vendor/LICENSE`, the public repository's licence as of v1.0.1). Inside this Action it is used under `EULA.md` (free tier) and `LICENSE-PAID-TERMS.md` (paid tier) |
| `vendor/snapshots/` | Four vendor snapshots, captured 2026-11-18 (`SNAPSHOTS.md`) | Byte-identical to the detector's `snapshots/` (tree `1597cabb`) | Not third-party as files (all rights reserved, as above). Each `FINDING` / `PASS` cell **quotes the vendor's documentation verbatim** with its URL; the quoted text belongs to Daytona, Docker, E2B and Modal respectively. |
| `vendor/LICENSE` | A record copy of the public repository's `LICENSE` (v1.0.1) | `NagaYu/isocheck` v1.0.1, git blob `5852b352` | — |

`vendor/MANIFEST.json` lists the git blob, sha256 and size of every bundled file and where each came from. The
Action checks the bundle against it before every run and does not run the detector when anything differs.

Whether these PyYAML modules are byte-identical to the PyPI sdist and to the other 6.0.3 wheels has not been
checked.

## Used, not bundled

These Actions are fetched by the GitHub runner at the pinned commits when the Action runs. They are not copied into
this repository.

| Action | Pinned commit | Release | Licence |
|---|---|---|---|
| `actions/setup-python` | `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` | v7.1.0 | MIT, "Copyright (c) 2018 GitHub, Inc. and contributors" |
| `actions/cache/restore`, `actions/cache/save` | `55cc8345863c7cc4c66a329aec7e433d2d1c52a9` | v6.1.0 | MIT, "Copyright (c) 2018 GitHub, Inc. and contributors" |

Both pins are the ones the FlagParity and RepoGrant Actions use; their licences were read at these commits for the
FlagParity Action (2026-11-27/28), and re-read at these commits on 2026-12-07 (both MIT, git blob `a426ef25`).

Python 3.12 is installed on the runner by `actions/setup-python`; it is not part of this repository. The wrapper
(`wrapper/`) uses the Python standard library only.

## What the detector reads about other products

The detector models how Docker Compose, the Dev Container specification and Docker build files compose, and the
documented defaults recorded in the snapshots. No source code of Docker, Compose, the Dev Containers tooling or any
sandbox vendor is in this repository. Product names (Claude Code, Docker Sandboxes, E2B, Modal, Daytona) are used to
say what the configuration refers to.

## Test material (`tests/`)

`tests/fixtures/sarif-schema-2.1.0.json` is the OASIS SARIF 2.1.0 JSON schema, kept with its copyright and notices
(`tests/fixtures/NOTICE-OASIS-SARIF.txt`). It is used by the tests only and is not used when the Action runs.
