"""Dockerfile parser → ``Layer`` (SPEC §2, §3).

Carries S2 (``ENV``/``ARG`` secrets, credential ``COPY``) and S5 (``USER``
root). Per SPEC §3: the last ``USER`` of the *final* stage wins as the runtime
posture; ``ENV``/``ARG`` secrets from *every* stage count for S2, because a
secret baked into an intermediate layer still leaks into the image history.
"""

from __future__ import annotations

import re

from ..determinism import sha256_text
from ..epm import Layer, looks_secretish
from .util import is_credential_path

_INSTRUCTION_RE = re.compile(r"^\s*([A-Za-z]+)\s+(.*)$", re.DOTALL)

# A heredoc opener (`RUN <<EOF`, `RUN <<-EOF`, `RUN <<"EOF"`, `RUN <<'EOF'`).
# The body that follows is shell input, NOT Dockerfile instructions, and ends at
# its delimiter line. Captures the delimiter (quotes/`-` stripped).
_HEREDOC_RE = re.compile(r"<<-?\s*(?:\"([^\"\n]+)\"|'([^'\n]+)'|([A-Za-z_][\w.-]*))")


def _heredoc_delimiters(instr: str) -> list[str]:
    """Delimiters opened by an instruction line, in order (usually one)."""
    out: list[str] = []
    for m in _HEREDOC_RE.finditer(instr):
        d = m.group(1) or m.group(2) or m.group(3)
        if d:
            out.append(d)
    return out


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """Join backslash-continuation lines; drop comments, blanks and heredoc
    bodies.

    Returns (line_number_of_first_physical_line, joined_instruction).

    Heredoc awareness (SPEC §3): a line inside a ``RUN <<EOF`` heredoc body is a
    shell line, not a Dockerfile instruction — Docker does not read a ``USER`` in
    it as the runtime user. Such body lines are skipped so they can neither mask
    the real final ``USER`` (evasion) nor fabricate one (false finding).
    """
    out: list[tuple[int, str]] = []
    physical = [raw.rstrip("\n") for raw in text.splitlines()]
    n = len(physical)
    i = 0
    while i < n:
        line = physical[i]
        if line.strip() == "" or line.lstrip().startswith("#"):
            i += 1
            continue
        start_ln = i + 1
        # join backslash-continuation lines into one logical instruction
        buf: list[str] = []
        while i < n:
            cur = physical[i]
            if cur.rstrip().endswith("\\"):
                buf.append(cur.rstrip()[:-1])
                i += 1
            else:
                buf.append(cur)
                i += 1
                break
        instr = " ".join(s.strip() for s in buf).strip()
        out.append((start_ln, instr))
        # if this instruction opened heredoc(s), consume the body up to and
        # including each delimiter line (in order); an unterminated heredoc runs
        # to end-of-file. Body lines are never emitted as instructions.
        pending = _heredoc_delimiters(instr)
        while i < n and pending:
            if physical[i].strip() == pending[0]:
                pending.pop(0)
            i += 1
    return out


def _parse_env_args(rest: str) -> list[tuple[str, str | None]]:
    """Parse the operands of ENV/ARG into (key, value|None) pairs.

    Handles ``ENV KEY=val KEY2=val2`` and legacy ``ENV KEY val``.
    """
    rest = rest.strip()
    pairs: list[tuple[str, str | None]] = []
    if "=" in rest:
        # token split respecting simple quoting
        tokens = re.findall(r"""(\S+?=(?:"[^"]*"|'[^']*'|\S*))""", rest)
        if tokens:
            for tok in tokens:
                k, v = tok.split("=", 1)
                pairs.append((k, v.strip("\"'")))
            return pairs
    # legacy "ENV KEY value..." or bare "ARG KEY"
    parts = rest.split(None, 1)
    if len(parts) == 1:
        pairs.append((parts[0], None))
    else:
        pairs.append((parts[0], parts[1].strip("\"'")))
    return pairs


# a NOPASSWD sudoers grant written in a RUN line: "user ALL=(root) NOPASSWD: /cmd"
_NOPASSWD_RE = re.compile(r"NOPASSWD\s*:\s*([^\"'\n>|;&]+)")


def _from_image(rest: str) -> tuple[str, str | None]:
    """Return (image, stage_alias) from a FROM operand string."""
    toks = [t for t in rest.split() if not t.startswith("--")]
    image = toks[0] if toks else ""
    alias = toks[2] if len(toks) >= 3 and toks[1].upper() == "AS" else None
    return image, alias


def parse_dockerfile(text: str, path: str) -> Layer:
    layer = Layer(path=path, format="dockerfile", sha256=sha256_text(text))

    stages: list[str] = []  # stage names/indices, final = last
    final_user: dict | None = None
    final_user_ln = 0
    env_entries: list[dict] = []
    aliases: dict[str, str] = {}  # stage alias -> resolved base image
    base_image: str | None = None
    sudo_grants: list[dict] = []  # final stage only (reset on FROM)
    sudo_unknown = False

    for ln, instr in _logical_lines(text):
        m = _INSTRUCTION_RE.match(instr)
        if not m:
            continue
        kw = m.group(1).upper()
        rest = m.group(2).strip()

        if kw == "FROM":
            stages.append(rest)
            # a new stage resets the runtime user to its base default (root)
            final_user = None
            final_user_ln = ln
            image, alias = _from_image(rest)
            image = aliases.get(image.lower(), image)  # FROM <earlier stage>
            base_image = image
            if alias:
                aliases[alias.lower()] = image
            # sudoers state does not carry across stages
            sudo_grants = []
            sudo_unknown = False
        elif kw == "USER":
            uid = rest.split(":", 1)[0].strip()
            is_root = uid in ("root", "0")
            final_user = {"uid": uid, "is_root": is_root, "has_sudo": False}
            final_user_ln = ln
        elif kw in ("ENV", "ARG"):
            stage_idx = max(len(stages) - 1, 0)
            for key, _val in _parse_env_args(rest):
                if not key:
                    continue
                env_entries.append(
                    {
                        "key": key,
                        "from": "literal" if kw == "ENV" else "build_arg",
                        "looks_secretish": looks_secretish(key),
                        "_locator": f"{path}:{ln} (stage {stage_idx} {kw})",
                    }
                )
        elif kw == "RUN":
            for gm in _NOPASSWD_RE.finditer(rest):
                cmds = [c.strip() for c in gm.group(1).split(",") if c.strip()]
                sudo_grants.append({"commands": cmds, "locator": f"{path}:{ln} (RUN)"})
        elif kw in ("COPY", "ADD"):
            # credential files copied into the image are S2 evidence
            operands = [t for t in rest.split() if not t.startswith("--")]
            # a sudoers file copied in: its grants are invisible (SPEC §1 S5 A1 iii)
            if operands and "sudoers" in operands[-1]:
                sudo_unknown = True
            for tok in operands:
                if is_credential_path(tok):
                    layer.mounts.append(
                        {
                            "source": tok,
                            "target": operands[-1] if operands else None,
                            "rw": True,
                            "is_host_path": False,
                            "is_credential_path": True,
                            "named": None,
                            "_locator": f"{path}:{ln} ({kw})",
                        }
                    )
                    break

    # Runtime user = final stage's last USER. No USER anywhere → root default.
    if final_user is None:
        layer.user = {"uid": None, "is_root": True, "has_sudo": False}
        layer.locators["user"] = f"{path} (no USER instruction → root default)"
    else:
        layer.user = final_user
        layer.locators["user"] = f"{path}:{final_user_ln}"

    layer.env = env_entries
    layer.base_image = base_image
    layer.sudo_grants = sudo_grants
    layer.sudo_unknown = sudo_unknown
    return layer
