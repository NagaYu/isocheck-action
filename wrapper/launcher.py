"""Step ③ detect: the launcher (BUSINESS-PHASE1-DESIGN.md §2.1 ③, §2.3, R-8; T-2).

One target = one configuration = one detector process (§2.1: the files of one invocation are composed as layers of
one configuration, so unrelated configurations must never share a process).

The process is started as

    <python> -E -s -B -X utf8 -c <LAUNCHER> <vendor dir> --json --snapshots <vendor dir>/snapshots
             --analyzed-at <D> --fail-severity <L> -- <file> [<file> ...]

with the input tree's root as the working directory (§2.3 (1): the verdict JSON records the path strings as given,
so the files are passed as the tree-relative strings the user wrote or discovery found, and the JSON is the one the
public CLI prints when run at the tree root, I-1).

LAUNCHER first replaces sys.path[0] -- with `-c` that entry is '' (the working directory, i.e. the untrusted input
tree) -- by the vendor directory's absolute path, removes that argument, sets stdout's newline to LF, and only then
imports `isocheck.cli` and calls `main` with the remaining arguments (§2.3 (2)). Before the replacement it imports
nothing but `sys` (built in).
A `yaml.py`, `isocheck/` or stdlib-named module placed in the input tree is therefore never imported; the tests plant
such files and check it.

The detector always gets --snapshots (§2.3 (3): the CLI otherwise prefers ./snapshots, i.e. the customer's),
--analyzed-at (I-4: the CLI otherwise reads date.today()), --json and --fail-severity. It never gets
--indeterminate: the verdict JSON keeps exit_code 3 and the wrapper decides what 3 means (§9.4).

`--` ends the options so that a file name starting with '-' is a file. The parsed arguments are the same as those of
`python3 -m isocheck <files...> --json --analyzed-at D --fail-severity L --snapshots S` (I-1's reference command).

-X utf8 and LF (T-12, measured on GitHub's Windows runner; BUSINESS-PHASE2-12.md §6): -E ignores PYTHONUTF8 /
PYTHONIOENCODING, so on Windows the detector's piped stdout was the locale's code page (cp1252) in text mode. A
verdict JSON with a character outside cp1252 (U+2192) made the detector fail with UnicodeEncodeError, one with a
cp1252 character (U+2014) was written as 0x97 and was not UTF-8; both became "internal" here and, with the default
on-error: warn, a FINDING passed with exit 0. Every verdict JSON also had CRLF line endings. UTF-8 mode (-X utf8, not
affected by -E) makes stdout UTF-8, and LAUNCHER sets its newline to LF before the detector is imported. The
detector (vendor/) is unchanged and prints the same text; its stdout bytes are now the same on every runner and equal
to the public CLI's on Linux and macOS (the public CLI run directly on Windows still prints cp1252 and CRLF).

Nothing but these arguments reaches the detector: no mode, no licence state. Environment variables of this Action
(IC_*) are removed from the child's environment, and -E makes it ignore PYTHON* variables. -B: no .pyc is written,
neither in the tree nor in vendor/ (vendor_check rejects any).

Reads stay in the tree (Action fix, ACTION-AUDIT.md A-4, 2026-12-20). The detector follows references
(devcontainer.json `dockerComposeFile` / `dockerFile`, Compose `extends.file`) and symlinks wherever they point, and
a YAML error quotes the offending line on stderr, which reached the job log. After the detector is imported and
before `main` runs, LAUNCHER installs an audit hook (`sys.addaudithook`, Python 3.8+): an `open`, `os.listdir` or
`os.scandir` of a path whose real path is not inside the input tree (the working directory), the vendor directory or
the standard library raises PermissionError. The detector reports that as `isocheck: cannot read <path>: …` and
exits 2 (an input error). The detector itself (vendor/) is unchanged; for a tree whose files and references stay
inside it the verdict JSON is the same bytes as before (I-1). `os.path.isfile` (a stat, not audited) still sees
whether an outside path exists; nothing of its content is read.

A detector that ran but ended without a verdict is the target's failure (Action fix, ACTION-AUDIT.md A-1): a crash
on the target's content (a traceback, stdout that is not a verdict, a code that disagrees with the verdict) is kind
"input-error", so with the default `on-input-error: fail` the step fails. Before the fix it was "internal" and the
default `on-error: warn` turned a FINDING that crashed the detector into exit 0. "internal" is now only a detector
that could not be started.
"""
import json
import os
import subprocess
import sys

# One line, no double quotes (Windows command-line quoting). Imports only `sys` before sys.path[0] is replaced.
# CONFINE (A-4) runs after the detector is imported and before main(): an audit hook that refuses to open or list
# anything whose real path is outside the tree (the working directory), the vendor directory, the standard library
# and the interpreter's other import directories (sys.path, whose first entry is now the vendor directory, never the
# tree: lib-dynload, or DLLs on Windows, for a lazily imported extension module). `r` and `c` are the allowed roots
# and the check; `h` is the hook (a lambda: one line, no `def`).
CONFINE = ("import os; n = os.path.normcase; q = os.path.realpath; "
           "r = tuple(sorted({n(q(x)) for x in (os.getcwd(), v, os.path.dirname(os.__file__)) + tuple(sys.path) "
           "if x})); "
           "c = lambda p: (lambda z: any(z == x or z.startswith(x.rstrip(os.sep) + os.sep) for x in r))(n(q(p))); "
           "h = lambda ev, a: None if ev not in ('open', 'os.listdir', 'os.scandir') or isinstance(a[0], int) "
           "or c(os.fsdecode(a[0]) if a[0] is not None else '.') "
           "else (_ for _ in ()).throw(PermissionError('outside the input tree (IsoCheck Action)')); "
           "sys.addaudithook(h); ")
LAUNCHER = ("import sys; v = sys.argv.pop(1); sys.path[0] = v; sys.stdout.reconfigure(newline=chr(10)); "
            "from isocheck.cli import main; " + CONFINE + "sys.exit(main(sys.argv[1:]))")

VERDICT_CODES = (0, 1, 3)
EXIT_USAGE = 2
SCHEMA_VERSION = "1"


def child_env(environ):
    return {k: v for k, v in environ.items() if not k.startswith("IC_")}


def detector_args(vendor_dir, files, analyzed_at, fail_severity):
    """The detector's arguments (what `main` receives)."""
    return (["--json", "--snapshots", os.path.join(vendor_dir, "snapshots"), "--analyzed-at", analyzed_at,
             "--fail-severity", fail_severity, "--"] + list(files))


def command(python, vendor_dir, files, analyzed_at, fail_severity):
    return ([python, "-E", "-s", "-B", "-X", "utf8", "-c", LAUNCHER, os.path.abspath(vendor_dir)]
            + detector_args(os.path.abspath(vendor_dir), files, analyzed_at, fail_severity))


def reference_command(python, vendor_dir, files, analyzed_at, fail_severity):
    """I-1's reference form (the public CLI at the tree root, with the vendored snapshots). Not used by the Action;
    the tests run it with PYTHONPATH=<vendor> to compare bytes."""
    return ([python, "-m", "isocheck"] + list(files)
            + ["--json", "--analyzed-at", analyzed_at, "--fail-severity", fail_severity,
               "--snapshots", os.path.join(os.path.abspath(vendor_dir), "snapshots")])


def run(vendor_dir, tree, files, analyzed_at, fail_severity, python=None, environ=None):
    """Run the detector for one target. Returns a dict:

      kind      "verdict"      exit 0, 1 or 3 and stdout is a verdict JSON whose exit_code is that code
                "input-error"  exit 2 and nothing on stdout (the detector's own usage / parse error, SPEC §4), or
                               (A-1) the detector ran and ended without a verdict: crashed, stdout not a verdict,
                               codes disagree ("crash": True)
                "internal"     the detector could not be started
      code      the process exit code (None when it could not start)
      stdout    the bytes printed (the verdict JSON, byte for byte, for kind "verdict")
      verdict   the parsed JSON (kind "verdict")
      message   one line for the log / summary (kind "input-error" and "internal")
    """
    cmd = command(python or sys.executable, vendor_dir, files, analyzed_at, fail_severity)
    try:
        p = subprocess.run(cmd, cwd=tree, env=child_env(environ if environ is not None else os.environ),
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as e:
        return {"kind": "internal", "code": None, "stdout": b"", "verdict": None,
                "message": "detector could not be started (%s)" % type(e).__name__}
    err = p.stderr.decode("utf-8", "replace").strip().splitlines()
    # the detector's own message starts with "isocheck:" (a parse error continues over several lines)
    last = next((l for l in err if l.startswith("isocheck:")), err[-1] if err else "")[:300]
    # A-1: the detector ran; ending without a verdict is this target's failure (an input error), never "internal"
    res = {"kind": "input-error", "code": p.returncode, "stdout": p.stdout, "verdict": None, "message": last,
           "stderr": p.stderr.decode("utf-8", "replace"), "crash": False}
    if p.returncode == EXIT_USAGE and not p.stdout:
        return res
    res["crash"] = True
    if p.returncode in VERDICT_CODES:
        try:
            doc = json.loads(p.stdout.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            doc = None
        if (isinstance(doc, dict) and doc.get("schema_version") == SCHEMA_VERSION
                and doc.get("exit_code") == p.returncode and isinstance(doc.get("class_verdicts"), dict)):
            res["kind"] = "verdict"
            res["crash"] = False
            res["verdict"] = doc
            return res
        res["message"] = "the detector stopped on this target's files without a verdict (exit %d)%s" % (
            p.returncode, (": " + last) if last else "")
        return res
    res["message"] = "the detector stopped on this target's files without a verdict (exit %s)%s" % (
        p.returncode, (": " + last) if last else "")
    return res
