#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Maintain scripts/qc-allowlists/exec-secret-argv-allow.txt and -pending.txt.

The lists are the approval record of the closed-world gate scripts/check-exec-secret-argv.py
(precedent 19497ef6, fail-closed allowlist gate). This tool is built so that it cannot
launder a finding into the allowlist:

  * DEFAULT MODE writes nothing that adds or deletes an entry. A triggered line that is
    not listed makes the run fail (exit 1) and prints it as file:line with its text.
  * A STALE entry (the line is gone or occurs fewer times than the entry's count) makes the
    default run fail (exit 1). ``--prune`` deletes stale entries and lowers counts; that is
    the only way an entry is removed or reduced, and it can never add.
  * ADDING needs ``--accept-new --why <#issue | reason: text>``. Each addition is printed as
    file:line and its text. ``--why`` is required and must be an issue number or a reason, so
    every entry says why it was accepted.
  * It REFUSES to add to the allowlist a pending line (same text, even under a renamed file), a
    line the prose rules flag, and a line the imported denylist rules flag
    (check-docs-no-argv-secrets.py), and any prose line (prose is never approved). A flagged
    or prose line can only go to the pending list: ``--accept-new --pending --why #<issue>``
    (a pending entry needs an issue number or a reason line, never an approval).
  * It is idempotent: a second run on its own output changes nothing.

The cloud-init regen script this replaces nothing of lacks a guard of this kind (#4831); this
one checks every refusal with ``refusal_cases`` from the gate's ``--self-test``.

Usage:
  scripts/regen-exec-secret-argv-allow.py                 reorder; exit 1 on a new or stale line
  scripts/regen-exec-secret-argv-allow.py --prune         also delete stale entries
  scripts/regen-exec-secret-argv-allow.py --accept-new --why 'reason: text'
  scripts/regen-exec-secret-argv-allow.py --accept-new --pending --why '#1234'
  scripts/regen-exec-secret-argv-allow.py --retag pending --match <regex> --why '#<issue>'
  scripts/regen-exec-secret-argv-allow.py --retag allow --to-pending --match <regex> --why '#<issue>'
  scripts/regen-exec-secret-argv-allow.py --check         exit 1 if the files would change
"""
import argparse
import difflib
import re
import subprocess
import sys
from collections import Counter, OrderedDict
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parent.parent
ALLOW_HEAD = """# Allowlist of the closed-world argv-secret gate scripts/check-exec-secret-argv.py.
# Form:  <why> | <file> | <count> | <normalised logical line>
# <why> is '#<issue>' or 'reason: <text>'. Keyed by file, line text and count, never by line
# number. Every executable-file line that names a secret-like thing must be listed here or
# in exec-secret-argv-pending.txt; an unknown line is red. Edit with
# scripts/regen-exec-secret-argv-allow.py only: additions need --accept-new and a --why.
"""
PENDING_HEAD = """# Lines that put a credential on an argv TODAY, each tied to the issue that fixes it. The gate
# prints them and passes; the entry is deleted in the PR that fixes the line (a stale entry is
# red). Form:  <#issue | reason: text> | <file> | <count> | <normalised logical line>
# Prose (markdown fences, html pre blocks) can only be pending, never allowed.
"""
Entry = Tuple[str, str, int, str, int]


# >>> sibling-load 9399 (canonical text; scripts/ci/sibling_load.py; test_sibling_load_9399 pins every copy)
class SiblingLoadError(ImportError):
    """A refused sibling load; ``reason`` is one of the fixed words the refusal line prints."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _sibling_path(filename):
    import os
    return os.path.join(os.path.dirname(os.path.realpath(__file__)), filename)


def _load_sibling(filename, module_name):
    import os
    import stat
    import sys
    import types
    here = os.path.dirname(os.path.realpath(__file__))
    try:
        here_st = os.stat(here)
    except OSError:
        raise SiblingLoadError("unreadable") from None
    here_id = (here_st.st_dev, here_st.st_ino)
    path = os.path.realpath(os.path.join(here, filename))
    if os.path.commonpath([here, path]) != here:
        raise SiblingLoadError("symlink leaves the script folder")
    loaded = sys.modules.get(module_name)
    if loaded is not None:
        if os.path.realpath(getattr(loaded, "__file__", None) or "") == path:
            return loaded
        raise SiblingLoadError("module name taken")
    # The script folder opened must have the device and inode the stat above recorded, so a swap of that folder or of
    # any folder above it (for a symlink or by a rename) is refused; each component below it is opened relative to the
    # descriptor before it and never through a symlink; the type check, the read and the compile use one descriptor.
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | nofollow
    parts = os.path.relpath(path, here).split(os.sep)
    dir_fd = None
    file_fd = None
    try:
        try:
            dir_fd = os.open(here, dir_flags)
            opened = os.fstat(dir_fd)
            if (opened.st_dev, opened.st_ino) != here_id:
                raise SiblingLoadError("unreadable")
            for part in parts[:-1]:
                child_fd = os.open(part, dir_flags, dir_fd=dir_fd)
                os.close(dir_fd)
                dir_fd = child_fd
            file_fd = os.open(parts[-1], os.O_RDONLY | nofollow | getattr(os, "O_NONBLOCK", 0), dir_fd=dir_fd)
        except FileNotFoundError:
            raise SiblingLoadError("absent") from None
        except OSError:
            raise SiblingLoadError("unreadable") from None
        try:
            if not stat.S_ISREG(os.fstat(file_fd).st_mode):
                raise SiblingLoadError("not a regular file")
            with os.fdopen(file_fd, "rb", closefd=False) as handle:
                source = handle.read()
        except OSError:
            raise SiblingLoadError("unreadable") from None
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if dir_fd is not None:
            os.close(dir_fd)
    if not source:
        raise SiblingLoadError("empty")
    module = types.ModuleType(module_name)
    module.__file__ = path
    saved_path = list(sys.path)
    sys.modules[module_name] = module
    try:
        exec(compile(source, path, "exec"), module.__dict__)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    finally:
        sys.path[:] = saved_path
    return module


def _sibling_refusal(prog, filename, exc):
    import sys
    why = exc.reason if isinstance(exc, SiblingLoadError) else type(exc).__name__
    if not why.replace(" ", "_").isidentifier():
        why = "BaseException"
    # The path comes from the checkout, so a control character in a folder name must not start a second output line
    # (a runner reads workflow commands at a line start): every non-printable character is written as its escape.
    shown = "".join(ch if ch.isprintable() else ascii(ch)[1:-1] for ch in _sibling_path(filename))
    print("%s: refused: sibling module %s at %s cannot be loaded (%s)" % (prog, filename, shown, why),
          file=sys.stderr, flush=True)
# <<< sibling-load 9399


SIBLING_PROG = "regen-exec-secret-argv-allow"
SIBLING_EXIT_LOAD_REFUSED = 2

try:
    _GATE = _load_sibling("check-exec-secret-argv.py", "gate_exec")
except (Exception, SystemExit) as exc:  # any failed load ends here with one fixed line (#9399)
    _sibling_refusal(SIBLING_PROG, "check-exec-secret-argv.py", exc)
    sys.exit(SIBLING_EXIT_LOAD_REFUSED)


def load_gate(_root: Path):
    return _GATE


def foreign_comments(head: str, text: str) -> List[str]:
    """Comment lines of an existing list file that render() would drop (#4902)."""
    keep = set(head.splitlines())
    return [ln for ln in text.splitlines()
            if ln.lstrip().startswith("#") and ln not in keep and not re.match(r"^#\d+ \|", ln)]


def lenient_pending(text: str) -> List[Entry]:
    """Pending rows read without the reason check, for --retag pending (the repair of a bad reason)."""
    out: List[Entry] = []
    for no, ln in enumerate(text.splitlines(), 1):
        if not ln.strip() or (ln.lstrip().startswith("#") and not re.match(r"^#\d+ \|", ln)):
            continue
        parts = ln.split(" | ", 3)
        if len(parts) == 4 and parts[2].strip().isdigit():
            out.append((parts[0].strip(), parts[1].strip(), int(parts[2]), " ".join(parts[3].split()), no))  # blanks read as the row (#5501)
    return out


def render(head: str, entries: List[Entry]) -> str:
    rows = sorted(entries, key=lambda e: (e[1], e[3]))
    return head + "".join("%s | %s | %d | %s\n" % (e[0], e[1], e[2], e[3]) for e in rows)


def is_prose(rel: str) -> bool:
    return rel.lower().endswith((".md", ".html", ".htm"))


def plan(gate, found, allow: List[Entry], pend: List[Entry], accept_new: bool, pending: bool,
         why: Optional[str], prune: bool, match: Optional[str] = None, dl=None,
         committed_pending: Optional[List[Entry]] = None,
         frozen: Optional[Set[str]] = None,
         gone: Optional[Dict[str, str]] = None) -> Tuple[int, List[Entry], List[Entry], List[str]]:
    """Pure core. Returns (exit code, new allow, new pending, messages). ``committed_pending`` is
    the pending list as committed at HEAD: a line pruned from pending in an earlier, uncommitted
    run is still refused for allow (#4996), and so is a lightly edited copy of it (#5103).
    ``frozen`` is the set of files that have a pending row at the merge base, at HEAD or now: no allow
    entry is added or raised in such a file (#5298, 5-agent vote 4d3ea1c5). The set is built from the
    current pending rows too, so it needs no argument to hold for the working tree. ``gone`` maps the text
    of every pending row that an earlier commit removed to that commit: no allow entry may carry such a
    text (#5299, 5-agent vote 4d3ea1c5)."""
    msgs: List[str] = []
    if accept_new and (why is None or not (gate.PEND_WHY_RE if pending else gate.WHY_RE).match(why)):
        return 2, allow, pend, ["--accept-new needs --why '#<issue>' (pending: an issue number only) or --why 'reason: <text>'"]
    if pending and not accept_new:
        return 2, allow, pend, ["--pending only works with --accept-new"]
    amap: Dict[Tuple[str, str], Entry] = {(e[1], e[3]): e for e in allow}
    pmap: Dict[Tuple[str, str], Entry] = {(e[1], e[3]): e for e in pend}
    pend_texts = {e[3] for e in pend} | {e[3] for e in (committed_pending or [])}
    frozen_files = set(frozen or ()) | {e[1] for e in pend} | {e[1] for e in (committed_pending or [])}
    # committed pending rows that are no longer pending (counted by text, the gate's rule)
    still = Counter(e[3] for e in pend)
    vanished: List[str] = []
    for e in committed_pending or []:
        if still[e[3]] > 0:
            still[e[3]] -= 1
        else:
            vanished.append(e[3])
    rc = 0
    occ: Dict[Tuple[str, str], list] = {}
    for rel, lines in found.items():
        for ln in lines:
            occ.setdefault((rel, ln[1]), []).append(ln)
    # stale handling
    for key in list(amap) + list(pmap):
        e = amap.get(key) or pmap[key]
        have = len(occ.get(key, []))
        listed = e[2]
        if key in amap and key in pmap:
            continue
        if have < listed:
            if prune:
                tgt = amap if key in amap else pmap
                if have == 0:
                    del tgt[key]
                else:
                    tgt[key] = (e[0], e[1], have, e[3], e[4])
                msgs.append("pruned %s:%d -> %d: %s" % (e[1], listed, have, e[3][:80]))
            else:
                rc = 1
                msgs.append("STALE entry (file has %d of %d): %s | %s" % (have, listed, e[1], e[3][:80]))
    # new lines
    if accept_new and match is None:
        fresh = [k for k, v in occ.items() if len(v) > (amap[k][2] if k in amap else 0) + (pmap[k][2] if k in pmap else 0)]
        if len(fresh) > 1:
            return 2, allow, pend, ["--accept-new would take %d new keys at once; pass --match <regex> so each "
                                    "addition is chosen (#4921)" % len(fresh)]
    for key, lines in sorted(occ.items()):
        rel, text = key
        listed = (amap[key][2] if key in amap else 0) + (pmap[key][2] if key in pmap else 0)
        if len(lines) <= listed:
            continue
        if match is not None and not re.search(match, rel + " " + text):
            continue
        extra = lines[listed:]
        for ln in extra:
            if not accept_new:
                rc = 1
                msgs.append("NEW %s:%d: %s" % (rel, ln[0], text[:160]))
        if not accept_new:
            continue
        flagged = any("denylist" in ln[2] for ln in extra)
        if not pending and (flagged or is_prose(rel)):
            rc = 1
            msgs.append("REFUSED %s:%d: %s line cannot be allowed (pending only): %s" % (
                rel, extra[0][0], "denylist-flagged" if flagged else "prose", text[:120]))
            continue
        if not pending:
            # #4902: an allow addition may not launder a pending line (same key, same text under a
            # renamed file, even one pruned in this run) and may not hold a line the prose rules flag.
            if key in pmap or text in pend_texts:
                rc = 1
                msgs.append("REFUSED %s:%d: the line is pending (or was, under another file); an allow entry "
                            "cannot replace a pending one: %s" % (rel, extra[0][0], text[:120]))
                continue
            near = [v for v in vanished if difflib.SequenceMatcher(None, text, v, autojunk=False).ratio()
                    >= gate.EDITED_PENDING_RATIO]
            if near:
                rc = 1
                msgs.append("REFUSED %s:%d: an edited copy of a line that left the pending list; it stays "
                            "pending (#5103): %s" % (rel, extra[0][0], text[:120]))
                continue
            hits = gate.prose_rule_hits(dl, text)
            if hits:
                rc = 1
                msgs.append("REFUSED %s:%d: the prose rules flag this line (%s); it can only be pending: %s" % (
                    rel, extra[0][0], ",".join(hits[:3]), text[:120]))
                continue
        if not pending and text in (gone or {}):
            rc = 1
            msgs.append("REFUSED %s:%d: the text of a pending row removed in commit %s cannot come back as an "
                        "allow entry; change the line, not the list (#5299): %s" % (
                            rel, extra[0][0], (gone or {})[text], text[:120]))
            continue
        if not pending and rel in frozen_files:
            rc = 1
            msgs.append("REFUSED %s:%d: the file has a pending row (at the merge base, at HEAD or now), so no "
                        "allow entry may be added or raised in it until #4929 Part 1 (#5298): %s" % (
                            rel, extra[0][0], text[:120]))
            continue
        tgt = pmap if pending else amap
        if key in tgt:
            e = tgt[key]
            tgt[key] = (why or e[0], e[1], e[2] + len(extra), e[3], e[4])
            msgs.append("BUMP %s %s: %d -> %d, reason now %r (was %r)" % (
                "pending" if pending else "allow", rel, e[2], e[2] + len(extra), why, e[0]))
        else:
            tgt[key] = (why or "", rel, len(extra), text, 0)
        for ln in extra:
            msgs.append("ADDED %s %s:%d: %s" % ("pending" if pending else "allow", rel, ln[0], text[:160]))
    return rc, list(amap.values()), list(pmap.values()), msgs


def retag(gate, allow: List[Entry], pend: List[Entry], source: str, match: Optional[str], why: Optional[str],
          to_pending: bool) -> Tuple[int, List[Entry], List[Entry], List[str]]:
    """Change the reason of matching entries, or move matching ALLOW entries to pending (#4911).

    Moving is one way: an entry can go from allow to pending (a known-unsafe line is recorded
    as such), never from pending to allow. ``match`` is required so a change is always chosen."""
    if match is None or why is None:
        return 2, allow, pend, ["--retag needs --match <regex> and --why"]
    if to_pending and source != "allow":
        return 2, allow, pend, ["--to-pending only moves allow entries (pending never moves to allow)"]
    pat = gate.PEND_WHY_RE if (to_pending or source == "pending") else gate.WHY_RE
    if not pat.match(why):
        return 2, allow, pend, ["--why %r is not valid for the target list (pending needs '#<issue>')" % why]
    src = allow if source == "allow" else pend
    hit = [e for e in src if re.search(match, e[1] + " " + e[3])]
    if not hit:
        return 2, allow, pend, ["--retag --match matched no %s entry" % source]
    msgs: List[str] = []
    new_src = [e for e in src if e not in hit]
    moved = [(why, e[1], e[2], e[3], e[4]) for e in hit]
    for e in hit:
        msgs.append("RETAG %s %s -> %s: %s | %s" % (source, e[0][:40], why if not to_pending else "pending " + why,
                                                    e[1], e[3][:100]))
    if to_pending:
        keys = {(e[1], e[3]) for e in pend}
        if any((e[1], e[3]) in keys for e in moved):
            return 2, allow, pend, ["--to-pending: a matching line is already pending"]
        return 0, new_src, pend + moved, msgs
    if source == "allow":
        return 0, new_src + moved, pend, msgs
    return 0, allow, new_src + moved, msgs


# ---------------------------------------------------------------- refusal cases
REFUSAL_CASE_COUNT = 34


def _f(gate, rel: str, line: str, flagged: bool = False):
    return {rel: [(3, gate.norm(line), ["assign:PW"] + (["denylist"] if flagged else []))]}


def refusal_cases(root: Path) -> List[str]:
    gate = load_gate(root)
    dl = gate.load_denylist(root)
    bad: List[str] = []
    a_line = 'MYSQL_PWD="$PW" mysql db'
    base = _f(gate, "x.sh", a_line)
    allowed: List[Entry] = [("reason: r", "x.sh", 1, gate.norm(a_line), 1)]

    rc, na, _np, _m = plan(gate, base, [], [], False, False, None, False, None, dl)
    if rc != 1 or na:
        bad.append("regen: default mode added or accepted an unlisted line")
    rc, *_ = plan(gate, base, [], [], True, False, None, False, None, dl)
    if rc != 2:
        bad.append("regen: --accept-new without --why was accepted")
    rc, *_ = plan(gate, base, [], [], True, False, "because", False, None, dl)
    if rc != 2:
        bad.append("regen: a free-text --why without 'reason:' was accepted")
    rc, na, _np, _m = plan(gate, _f(gate, "x.sh", 'curl -u a:$B h', True), [], [], True, False, "reason: r", False, None, dl)
    if rc != 1 or na:
        bad.append("regen: a denylist-flagged line was added to the allowlist")
    rc, na, _np, _m = plan(gate, _f(gate, "x.sh", a_line, True), [], [], True, False, "reason: r", False, None, dl)
    if rc != 1 or na:
        bad.append("regen: a denylist-tagged line the prose rules pass was added to allow (#4910)")
    rc, na, _np, _m = plan(gate, _f(gate, "d.md", "mysql -p$PW db"), [], [], True, False, "reason: r", False, None, dl)
    if rc != 1 or na:
        bad.append("regen: a prose line was added to the allowlist")
    rc, na, _np, _m = plan(gate, {}, allowed, [], False, False, None, False, None, dl)
    if rc != 1 or not na:
        bad.append("regen: a stale entry did not fail the default run")
    rc, na, _np, _m = plan(gate, {}, allowed, [], False, False, None, True, None, dl)
    if rc != 0 or na:
        bad.append("regen: --prune did not delete a stale entry")
    rc, na, _np, msgs = plan(gate, base, [], [], True, False, "reason: reviewed", False, None, dl)
    if rc != 0 or len(na) != 1 or not any(m.startswith("ADDED allow x.sh:3") for m in msgs):
        bad.append("regen: --accept-new did not add and print file:line")
    else:
        t1 = render(ALLOW_HEAD, na)
        rc2, na2, _p2, _m2 = plan(gate, base, na, [], False, False, None, False, None, dl)
        if rc2 != 0 or render(ALLOW_HEAD, na2) != t1:
            bad.append("regen: a second run changed the output (not idempotent)")
    # #4921: a bump takes the new reason, and a bulk accept needs --match
    base2 = {"x.sh": base["x.sh"] * 2}
    rc, na, _np, msgs = plan(gate, base2, allowed, [], True, False, "reason: second site", False, None, dl)
    if rc != 0 or not na or na[0][0] != "reason: second site" or not any(m.startswith("BUMP") for m in msgs):
        bad.append("regen: a count bump kept the old reason (#4921)")
    many = {"x.sh": [(3, gate.norm(a_line), ["assign:PW"]), (4, "tool --token $T", ["assign:T"])]}
    rc, na, _np, _m = plan(gate, many, [], [], True, False, "reason: r", False, None, dl)
    if rc != 2 or na:
        bad.append("regen: --accept-new without --match took several new keys at once (#4921)")
    # #4902: laundering a pending line into allow
    pend_e: List[Entry] = [("#1", "x.sh", 1, gate.norm(a_line), 1)]
    rc, na, _np, _m = plan(gate, base2, [], pend_e, True, False, "reason: r", False, None, dl)
    if rc != 1 or na:
        bad.append("regen: --accept-new moved a pending key into allow (#4902)")
    # #5298 (5-agent vote 4d3ea1c5): no allow entry is added or raised in a file with a pending row
    fresh_line = "export SERVICE_PASSWORD"
    other_pend: List[Entry] = [("#1", "x.sh", 1, "x --token $T", 1)]
    fx = _f(gate, "x.sh", fresh_line)
    rc, na, _np, _m = plan(gate, fx, [], [], True, False, "reason: r", False, None, dl, None, {"x.sh"})
    if rc != 1 or na:
        bad.append("regen: a new allow entry was added in a file that had a pending row at the base (#5298)")
    rc, na, _np, _m = plan(gate, fx, [], other_pend, True, False, "reason: r", False, None, dl)
    if rc != 1 or na:
        bad.append("regen: a new allow entry was added in a file with a pending row now (#5298)")
    rc, na, _np, _m = plan(gate, fx, [], [], True, False, "reason: r", False, None, dl, other_pend)
    if rc != 1 or na:
        bad.append("regen: a new allow entry was added in a file with a pending row at HEAD (#5298)")
    rc, na, _np, _m = plan(gate, _f(gate, "y.sh", fresh_line), [], [], True, False, "reason: r", False, None, dl,
                           None, {"x.sh"})
    if rc != 0 or len(na) != 1:
        bad.append("regen: a new allow entry was refused in a file with no pending row (#5298)")
    fx2 = {"x.sh": fx["x.sh"] * 2}
    had: List[Entry] = [("reason: r", "x.sh", 1, gate.norm(fresh_line), 1)]
    rc, na, _np, _m = plan(gate, fx2, had, [], True, False, "reason: r", False, None, dl, None, {"x.sh"})
    if rc != 1 or na != had:
        bad.append("regen: an allow count was raised in a file that had a pending row (#5298)")
    rc, na, _np, _m = plan(gate, fx, had, [], True, False, "reason: r", False, None, dl, None, {"x.sh"})
    if rc != 0 or na != had:
        bad.append("regen: an unchanged allow entry in a frozen file was judged again (#5298)")
    # #5299 (5-agent vote 4d3ea1c5): the text of a pending row that an earlier commit removed cannot return
    rc, na, _np, msgs = plan(gate, _f(gate, "y.sh", fresh_line), [], [], True, False, "reason: r", False, None, dl,
                             None, None, {gate.norm(fresh_line): "abc1234"})
    if rc != 1 or na or "abc1234" not in " ".join(msgs):
        bad.append("regen: the text of a removed pending row was added as an allow entry (#5299)")
    rc, na, _np, _m = plan(gate, _f(gate, "y.sh", fresh_line), [], [], True, False, "reason: r", False, None, dl,
                           None, None, {"some other text": "abc1234"})
    if rc != 0 or len(na) != 1:
        bad.append("regen: an allow entry unrelated to any removed pending row was refused (#5299)")
    # the #5298 report: --prune and --accept-new in one run. The pruned pending row still froze its file
    stale_pend: List[Entry] = [("#1", "x.sh", 1, "x --gone $T", 1)]
    rc, na, np_, _m = plan(gate, fx, [], stale_pend, True, False, "reason: r", True, None, dl)
    if rc != 1 or na or np_:
        bad.append("regen: --prune with --accept-new let a new allow entry into the file of the pruned "
                   "pending row (#5298)")
    renamed = _f(gate, "y.sh", a_line)
    rc, na, _np, _m = plan(gate, renamed, [], pend_e, True, False, "reason: renamed", True, None, dl)
    if rc != 1 or na:
        bad.append("regen: a renamed file moved a pending line into allow (#4902)")
    # #4996: a second run after a --prune that dropped the pending row: the committed row refuses
    rc, na, _np, _m = plan(gate, base2, [], [], True, False, "reason: r", False, None, dl, pend_e)
    if rc != 1 or na:
        bad.append("regen: a pending line pruned in an earlier run was added to allow (#4996)")
    # #5103: a lightly edited copy of a committed pending line that left the list stays pending
    edited = a_line.replace("db", "db2")
    rc, na, _np, _m = plan(gate, _f(gate, "x.sh", edited), [], [], True, False, "reason: r", False, None, dl,
                           pend_e)
    if rc != 1 or na:
        bad.append("regen: an edited copy of a pending line that left the list was added to allow (#5103)")
    hdr = 'curl -H "X-API-Key: $k" http://h/'
    rc, na, _np, _m = plan(gate, _f(gate, "x.sh", hdr), [], [], True, False, "reason: r", False, None, dl)
    if rc != 1 or na:
        bad.append("regen: a line the prose rules flag was added to allow (#4902)")
    # #4911: retag may move allow to pending, never the reverse, and needs a chosen match
    rc, *_ = retag(gate, allowed, pend_e, "allow", None, "#1", True)
    if rc != 2:
        bad.append("regen: --retag ran without --match (#4911)")
    rc, *_ = retag(gate, allowed, pend_e, "pending", "x.sh", "#1", True)
    if rc != 2:
        bad.append("regen: --to-pending moved a pending entry toward allow (#4911)")
    rc, *_ = retag(gate, allowed, pend_e, "allow", "x.sh", "#1", True)
    if rc != 2:
        bad.append("regen: --to-pending duplicated a line that is already pending (#4911)")
    rc, na, _np, _m = plan(gate, base, [], [], True, True, "reason: r", False, None, dl)
    if rc != 2 or _np:
        bad.append("regen: a pending addition took a reason with no issue number (#4911)")
    rc, na, npd, _m = retag(gate, allowed, [], "allow", "x.sh", "reason: unsafe", True)
    if rc != 2 or na != allowed:
        bad.append("regen: a pending entry took a reason with no issue number (#4911)")
    rc, na, npd, _m = retag(gate, allowed, [], "allow", "x.sh", "#7", True)
    if rc != 0 or na or len(npd) != 1 or npd[0][0] != "#7":
        bad.append("regen: --to-pending did not move the allow entry (#4911)")
    rows = render(ALLOW_HEAD, [("#2", "b.sh", 1, "y", 1), ("#1", "a.sh", 1, "x", 1)]).split("\n")
    if rows[-3:-1] != ["#1 | a.sh | 1 | x", "#2 | b.sh | 1 | y"]:
        bad.append("regen: rendered rows are not sorted by file then text (#4910)")
    if foreign_comments(ALLOW_HEAD, ALLOW_HEAD + "#12 | f | 1 | x\n"):
        bad.append("regen: an issue-keyed entry row was taken for a hand comment (#4902)")
    if not foreign_comments(ALLOW_HEAD, ALLOW_HEAD + "# a hand note\n"):
        bad.append("regen: a hand-written comment line would be dropped silently (#4902)")
    # #5501: a committed pending row with a line terminator or trailing blanks is read as the row
    if [e[3] for e in lenient_pending("#1 | a.sh | 1 | export X \t\r\n#2 | b.sh | 1 | export  Y\r")] != ["export X", "export Y"]:
        bad.append("regen: a pending row with a CR or trailing blanks was read with that text, not as the row (#5501)")
    return bad


# ---------------------------------------------------------------- cli
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Maintain the exec-secret-argv allow and pending lists.")
    ap.add_argument("--accept-new", action="store_true", help="add triggered lines that are not listed")
    ap.add_argument("--pending", action="store_true", help="with --accept-new: add to the pending list")
    ap.add_argument("--why", help="'#<issue>' or 'reason: <text>' for every addition")
    ap.add_argument("--match", help="with --accept-new: only lines whose '<file> <text>' matches this regex")
    ap.add_argument("--prune", action="store_true", help="delete stale entries and lower counts")
    ap.add_argument("--retag", choices=("allow", "pending"),
                    help="change the reason of the entries chosen by --match in that list")
    ap.add_argument("--to-pending", action="store_true",
                    help="with --retag allow: move the chosen allow entries to pending (--why '#<issue>')")
    ap.add_argument("--check", action="store_true", help="write nothing; exit 1 if the files would change")
    ap.add_argument("--root", default=str(ROOT))
    return ap


def main(argv: List[str]) -> int:
    args = build_parser().parse_args(argv[1:])
    root = Path(args.root)
    try:
        gate = load_gate(root)
        dl = gate.load_denylist(root)
        found, _, _ = gate.scan_repo(root, dl)
        allow, pend, faults = gate.load_lists(root)
    except (OSError, RuntimeError, SyntaxError) as exc:
        print("FAULT: %s" % exc, file=sys.stderr)
        return 2
    if args.retag == "pending" or args.prune:
        # retag and prune are the repairs for a pending row with a bad reason (it may be stale),
        # so those faults do not stop them; the gate still faults on any row left behind
        faults = [f for f in faults if not (f.startswith("pending:") and "bad why" in f)]
        pend = lenient_pending((root / gate.PENDING_FILE).read_text(encoding="utf-8"))
    if faults:
        print("\n".join("FAULT: " + f for f in faults), file=sys.stderr)
        return 2
    cur_allow = (root / gate.ALLOW_FILE).read_text(encoding="utf-8")
    cur_pend = (root / gate.PENDING_FILE).read_text(encoding="utf-8")
    dropped = foreign_comments(ALLOW_HEAD, cur_allow) + foreign_comments(PENDING_HEAD, cur_pend)
    if dropped:
        print("FAULT: a hand-written comment line would be dropped; remove it or move it into the head "
              "of the tool (#4902): %s" % dropped[0][:100], file=sys.stderr)
        return 2
    committed: List[Entry] = []
    frozen: Set[str] = set()
    gone: Dict[str, str] = {}
    if args.accept_new and not args.pending:
        try:
            gone = gate.removed_pending_rows(root)
        except (RuntimeError, OSError, subprocess.CalledProcessError) as exc:
            print("FAULT: %s" % exc, file=sys.stderr)
            return 2
        try:
            old = gate._git(root, "show", "HEAD:" + gate.PENDING_FILE)
        except (OSError, subprocess.CalledProcessError) as exc:
            print("FAULT: cannot read the committed pending list (fail closed, #4996): %s" % exc,
                  file=sys.stderr)
            return 2
        committed = lenient_pending(old)
        ref = gate.base_ref()
        if ref:  # the merge base too: a pending row removed by an earlier commit of this branch still freezes its file
            try:
                _mb, renames, base_pend, _ba = gate.base_state(root, ref)
            except RuntimeError as exc:
                print("FAULT: %s" % exc, file=sys.stderr)
                return 2
            frozen = {renames.get(e[1], e[1]) for e in base_pend}
    if args.retag:
        rc, na, np_, msgs = retag(gate, allow, pend, args.retag, args.match, args.why, args.to_pending)
    else:
        rc, na, np_, msgs = plan(gate, found, allow, pend, args.accept_new, args.pending, args.why, args.prune,
                                 args.match, dl, committed, frozen, gone)
    for m in msgs:
        print(m, file=sys.stderr if m.startswith(("NEW", "STALE", "REFUSED")) else sys.stdout)
    if rc == 2:
        return 2
    if args.retag and args.check:
        return 2
    new_allow = render(ALLOW_HEAD, na)
    new_pend = render(PENDING_HEAD, np_)
    changed = (new_allow != cur_allow) or (new_pend != cur_pend)
    if args.check:
        if changed:
            print("regen: the lists would change", file=sys.stderr)
        return 1 if changed or rc else 0
    if rc == 0:
        if changed:
            (root / gate.ALLOW_FILE).write_text(new_allow, encoding="utf-8")
            (root / gate.PENDING_FILE).write_text(new_pend, encoding="utf-8")
            print("regen: lists written")
        else:
            print("regen: no change")
    else:
        print("regen: nothing written (exit %d)" % rc, file=sys.stderr)
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv))
