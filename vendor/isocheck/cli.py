"""IsoCheck CLI (SPEC §4/§8).

    isocheck <files…> [--snapshots DIR] [--fail-severity L] [--json]
                       [--analyzed-at YYYY-MM-DD] [--indeterminate fail|warn]
    isocheck partb     [--snapshots DIR] [--json] [--analyzed-at YYYY-MM-DD]

The one clock read lives here (``--analyzed-at`` default = today), stamped into
the report as ``analyzed_at`` and passed into the pure core. The core itself
reads no clock.
"""

from __future__ import annotations

import argparse
import sys
from datetime import date

from .determinism import to_json
from .engine import analyze
from .loader import LoadError, build_layers, detect_format
from .severity import ALL_CLASSES, CLASS_TITLE
from .snapshots import SnapshotError, load_snapshots_dir, vendor_class_verdicts
from .verdict import EXIT_INDETERMINATE, EXIT_USAGE
from .version import ISOCHECK_VERSION


def _default_snapshots_dir() -> str:
    import os

    cand = os.path.join(os.getcwd(), "snapshots")
    if os.path.isdir(cand):
        return cand
    # fall back to the snapshots shipped next to the repo root of this package
    pkg_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(pkg_root, "snapshots")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="isocheck",
        description="Deterministic, offline verifier of agent-sandbox isolation posture.",
    )
    p.add_argument("--version", action="version", version=f"isocheck {ISOCHECK_VERSION}")
    p.add_argument("files", nargs="*", help="Compose / Dockerfile / devcontainer.json inputs")
    p.add_argument("--snapshots", default=None, metavar="DIR", help="vendor snapshot directory")
    p.add_argument(
        "--fail-severity",
        default="High",
        choices=["Low", "Medium", "High", "Critical"],
        help="minimum finding severity that sets exit code 1 (default: High)",
    )
    p.add_argument("--json", action="store_true", help="emit the deterministic JSON report")
    p.add_argument("--analyzed-at", default=None, metavar="YYYY-MM-DD", help="inject the analysis date")
    p.add_argument("--partb", action="store_true", help="print the vendor defaults matrix (Part B)")
    p.add_argument(
        "--indeterminate",
        default="fail",
        choices=["fail", "warn"],
        help="how an INDETERMINATE-only result exits: 'fail' = exit 3 (default, "
        "SPEC §4 contract); 'warn' = warn on stderr and exit 0 (the free "
        "Action's default, DECISIONS D-18). Findings still exit 1.",
    )
    return p


def _analyzed_date(arg: str | None) -> tuple[str, date]:
    if arg:
        y, m, d = (int(x) for x in arg.split("-"))
        dd = date(y, m, d)
    else:
        dd = date.today()
    return dd.isoformat(), dd


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    snap_dir = args.snapshots or _default_snapshots_dir()
    analyzed_str, analyzed_dt = _analyzed_date(args.analyzed_at)

    try:
        snapshots = load_snapshots_dir(snap_dir)
    except SnapshotError as exc:
        print(f"isocheck: snapshot error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    # Part B mode
    partb = args.partb or (len(args.files) == 1 and args.files[0] == "partb")
    if partb:
        return _run_partb(snapshots, analyzed_str, analyzed_dt, args.json)

    if not args.files:
        print("isocheck: no input files (try --partb, or pass a Compose/Dockerfile/devcontainer file)", file=sys.stderr)
        return EXIT_USAGE

    try:
        layers, snapshots_used, stale_paths, unresolved = build_layers(
            args.files, snapshots, analyzed_dt
        )
    except (LoadError, SnapshotError) as exc:
        print(f"isocheck: {exc}", file=sys.stderr)
        return EXIT_USAGE

    report, exit_code = analyze(
        layers,
        analyzed_at=analyzed_str,
        fail_severity=args.fail_severity,
        stale_vendor_paths=stale_paths,
        snapshots_used=snapshots_used,
        unresolved=unresolved,
    )

    if args.json:
        sys.stdout.write(to_json(report))
    else:
        sys.stdout.write(_render_text(report))

    # D-18: the report (stdout) always records the core verdict, including
    # exit_code 3; only the process exit is relaxed, and only for exit 3.
    if exit_code == EXIT_INDETERMINATE and args.indeterminate == "warn":
        undecided = sorted(
            f"{f['class']}: {f.get('note') or 'INDETERMINATE'}"
            for f in report["findings"]
            if f.get("verdict") == "INDETERMINATE"
        )
        print(
            "isocheck: warning: INDETERMINATE, not failing (--indeterminate warn): "
            + "; ".join(undecided),
            file=sys.stderr,
        )
        return 0
    return exit_code


def _render_text(report: dict) -> str:
    lines: list[str] = []
    lines.append(f"IsoCheck {report['isocheck_version']}  (analyzed_at {report['analyzed_at']})")
    lines.append("inputs:")
    for s in report["inputs"]:
        lines.append(f"  - {s['path']} [{s['format']}] {s['sha256'][:12]}")
    if report["snapshots_used"]:
        lines.append("snapshots:")
        for s in report["snapshots_used"]:
            flag = " STALE" if s.get("stale") else ""
            lines.append(f"  - {s['vendor']} {s['snapshot_id']} (retrieved {s['retrieved_at']}){flag}")
    if report["unresolved_references"]:
        lines.append("unresolved references:")
        for u in report["unresolved_references"]:
            lines.append(f"  - {u.get('ref')} (from {u.get('from')})")
    lines.append("")
    lines.append("class verdicts:")
    for c in ALL_CLASSES:
        v = report["class_verdicts"][c]
        lines.append(f"  {c} {CLASS_TITLE[c]:<36} {v}")
    lines.append("")
    if report["findings"]:
        lines.append("findings:")
        for f in report["findings"]:
            lines.append(f"  [{f['severity']}] {f['class']} — {f['verdict']}")
            for fact in f.get("facts", []):
                lines.append(f"      · {fact}")
            if f.get("composition_regression"):
                cr = f["composition_regression"]
                lines.append(
                    f"      ↳ composition_regression: {cr['field']} isolated by "
                    f"{cr['isolated_by']}, weakened by {cr['weakened_by']}"
                )
            if f.get("note"):
                lines.append(f"      note: {f['note']}")
    if report.get("class_notes"):
        lines.append("notes (classes that pass):")
        for c, note in sorted(report["class_notes"].items()):
            lines.append(f"  {c} — {note}")
    lines.append("")
    lines.append(f"overall: {report['overall']}   exit: {report['exit_code']}")
    lines.append("")
    return "\n".join(lines)


def _run_partb(snapshots: dict, analyzed_str: str, analyzed_dt: date, as_json: bool) -> int:
    matrix: dict[str, dict] = {}
    for vendor in sorted(snapshots):
        matrix[vendor] = vendor_class_verdicts(snapshots[vendor], analyzed_dt)
    payload = {
        "isocheck_version": ISOCHECK_VERSION,
        "analyzed_at": analyzed_str,
        "part_b": matrix,
    }
    if as_json:
        sys.stdout.write(to_json(payload))
        return 0
    out: list[str] = [f"IsoCheck Part B — vendor documented defaults (analyzed_at {analyzed_str})", ""]
    header = "vendor".ljust(18) + "".join(c.ljust(16) for c in ALL_CLASSES)
    out.append(header)
    out.append("-" * len(header))
    for vendor in sorted(matrix):
        row = vendor.ljust(18)
        for c in ALL_CLASSES:
            cell = matrix[vendor].get(c)
            row += (cell["verdict"] if cell else "—").ljust(16)
        out.append(row)
    out.append("")
    out.append("verdicts: FINDING / PASS / NOT_APPLICABLE / NOT_DETERMINABLE / INDETERMINATE(stale)")
    out.append("every scored cell carries a verbatim vendor quote + URL + retrieval date (see snapshots/).")
    out.append("")
    sys.stdout.write("\n".join(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
