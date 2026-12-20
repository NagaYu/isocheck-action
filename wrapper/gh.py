"""GitHub Actions plumbing: workflow commands, step outputs, job summary. Standard library only.

Copied from the FlagParity build (../FlagBound/action/wrapper/gh.py), with one addition: `set_output` writes a
multi-line value with the documented `name<<DELIMITER` form (the `report-paths` output is newline-separated).

Action fix (ACTION-AUDIT.md A-2, A-6; 2026-12-20): text from the customer's files is also cleaned of control
characters and bidirectional controls (`clean`), in workflow commands and in Markdown; `md` also stops GitHub from
turning such text into links, mentions and emoji; and `log_line` makes a line of untrusted text (the detector's
stderr) safe to print in the job log, where the runner would otherwise read `::` and the legacy `##[` form as
workflow commands.
"""
import os
import re
import sys

# C0 controls (tab, LF and CR are handled by the callers), DEL, C1 controls, and the bidirectional controls that
# reorder what is shown (ALM, LRM, RLM, LRE..RLO, LRI..PDI): replaced by U+FFFD, as JUnit already does for XML.
_UNSAFE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
ZWSP = "\u200b"


def clean(s):
    """str(s) with control characters and bidirectional controls replaced by U+FFFD (tab, LF, CR kept)."""
    return _UNSAFE.sub("\ufffd", str(s))


def log_line(s):
    """One line of untrusted text for the job log: cleaned, line breaks removed, and neither `::` (a workflow
    command when a line starts with it) nor `##[` (the runner's legacy command form, read anywhere in a line) left."""
    s = clean(s).replace("\r", " ").replace("\n", " ")
    while "::" in s:
        s = s.replace("::", ": :")
    while "##[" in s:
        s = s.replace("##[", "# #[")
    return s


def _esc_data(s):
    return clean(s).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _esc_prop(s):
    return _esc_data(s).replace(":", "%3A").replace(",", "%2C")


def command(name, message, **props):
    """Write one workflow command (::warning file=..,title=..::message). Values are escaped so that text taken
    from the customer's files (claim text, paths, target names) cannot end the command or start a new one."""
    p = ",".join("%s=%s" % (k, _esc_prop(v)) for k, v in props.items() if v is not None)
    sys.stdout.write("::%s%s::%s\n" % (name, (" " + p) if p else "", _esc_data(message)))
    sys.stdout.flush()


def warning(message, **props):
    command("warning", message, **props)


def error(message, **props):
    command("error", message, **props)


def notice(message, **props):
    command("notice", message, **props)


def set_output(name, value):
    path = os.environ.get("GITHUB_OUTPUT")
    if not path:
        return
    value = str(value)
    with open(path, "a", encoding="utf-8", newline="\n") as fh:
        if "\n" in value or "\r" in value:
            delim = "ghadelimiter_" + os.urandom(16).hex()
            fh.write("%s<<%s\n%s\n%s\n" % (name, delim, value.replace("\r", ""), delim))
        else:
            fh.write("%s=%s\n" % (name, value))


def append_summary(text):
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        sys.stdout.write(text)
        return
    with open(path, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


_MD_SPECIAL = set("\\`*_[]|~$#")
_MD_ENTITY = {"&": "&amp;", "<": "&lt;", ">": "&gt;"}
_WORD = re.compile(r"[A-Za-z0-9_+\-]")
_WWW = re.compile(r"(?i)(?<![A-Za-z0-9])(www)(?=\.)")


def md(s):
    """Escape arbitrary text (from the customer's files) for GitHub-flavoured Markdown, for use inside a line
    (never at the start of one): emphasis, code, links, HTML, table cells, strikethrough, math and heading characters
    are backslash-escaped, &, < and > become HTML entities, and line breaks become spaces. Control characters and
    bidirectional controls become U+FFFD. A zero-width space (U+200B) goes after `@` and after `:` when a word
    character or `/` follows, and after a `www` followed by `.`: GitHub then makes no autolink (`https://…`, `www.…`,
    an e-mail address), @mention or :emoji: out of the text; what is shown reads the same (A-6)."""
    text = _WWW.sub("\\1" + ZWSP, clean(s))
    out = []
    for i, ch in enumerate(text):
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if ch in "\r\n":
            out.append(" ")
        elif ch in _MD_ENTITY:
            out.append(_MD_ENTITY[ch])
        elif ch in _MD_SPECIAL:
            out.append("\\" + ch)
        elif ch == "@" and _WORD.match(nxt):
            out.append(ch + ZWSP)
        elif ch == ":" and (nxt == "/" or _WORD.match(nxt)):
            out.append(ch + ZWSP)
        else:
            out.append(ch)
    return "".join(out)
