#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Rewrite scripts/qc-allowlists/argv-secrets-operand-allow.txt (#5722, PR 4810 round 11).

5-agent vote (4d3ea1c5), decision eda8d8fb: scripts/check-docs-no-argv-secrets.py flags a
credential-shaped operand under a head it does not model (an unknown program), or in a
bash array body (#5723). The only exemption is a reviewed line in the allowlist, keyed by
file, class and the sha256 of the whole command text, never a program name. This script
renders that file with the gate's allow_render, and the gate fails unless the file is
byte-identical to that render (#5836). Neither can tell who typed a line: a hand-typed line
that this script would write the same way passes, so the approval is the reviewed diff.

By default it only deletes and reorders: an entry that no longer matches a hit is removed,
the rest are written in tree order (file, then line), and a hit with no entry is printed as
NEW and refused (exit 1) without being added. --accept-new also writes the NEW entries, each
printed so the approval is named in the run output as well as in the diff. --check writes
nothing and exits 1 when a rewrite would change the file or a NEW entry is pending. A file
with a form fault is never rewritten (exit 2). --self-test runs the planner on fixed cases.

F1 (round 12): a hit whose flagged operand value is literal (operand_value_kind in the gate:
neither an expansion nor a placeholder) is never written, even with --accept-new. It is
printed as REFUSED-LITERAL with its file, class, hash, value kind and masked preview, the run
exits 1 in every mode, and the fix is to move the value out of the command line.
The design copies scripts/regen-cloud-init-token-allow.py.

Usage: regen-argv-secrets-allow.py [--accept-new | --check | --self-test] [<repo-root>]
"""
import argparse
import sys
from collections import Counter
from pathlib import Path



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


SIBLING_PROG = "regen-argv-secrets-allow"
SIBLING_EXIT_LOAD_REFUSED = 2

try:
    _GATE = _load_sibling("check-docs-no-argv-secrets.py", "argv_gate")
except (Exception, SystemExit) as exc:  # any failed load ends here with one fixed line (#9399)
    _sibling_refusal(SIBLING_PROG, "check-docs-no-argv-secrets.py", exc)
    sys.exit(SIBLING_EXIT_LOAD_REFUSED)


def load_gate(_root: Path):
    return _GATE


def render(g, keys) -> str:
    """#5836: the gate's own render (its ALLOW_HEADER), so the gate can require byte identity."""
    return g.allow_render(keys)


def refused_lines(refused) -> list:
    """F1 (round 12): one named refusal per literal-valued hit; the preview is masked."""
    return ["REFUSED-LITERAL: %s | %s | %s | %s | %s" % k for k in refused]


def plan(g, old_text: str, now, accept: bool):
    """(new text or None on a fault, report lines, NEW count). now: the waivable keys of the
    tree's hits in tree order. Without accept, only entries that still match are kept."""
    entries, faults = g.load_allow(old_text)
    if faults:
        return None, ["FAULT: " + f for f in faults], 0
    have = Counter(entries)
    want = Counter(now)
    removed = have - want
    added = want - have
    keep = Counter(have)
    out = []
    for k in now:
        if accept or keep[k] > 0:
            out.append(k)
            keep[k] -= 1
    lines = ["REMOVED: %s | %s | %s | %s | %s" % k for k in sorted(removed.elements())]
    lines += ["NEW: %s | %s | %s | %s | %s" % k for k in sorted(added.elements())]
    return render(g, out), lines, sum(added.values())


def self_test(g) -> int:
    """Fixed cases for plan(); the keys are synthetic and hold no credential."""
    a = ("docs/a.md", g.UNKNOWN_TAG, "a" * 32, g.VALUE_EXPANSION, "tool -v n=*")
    b = ("docs/b.md", g.UNKNOWN_TAG, "b" * 32, g.VALUE_NONE, "tool -v m=*")
    c = ("scripts/c.sh", g.UNKNOWN_TAG, "c" * 32, g.VALUE_PLACEHOLDER, "tool --set k=*")
    d = ("scripts/d.sh", g.ARRAY_TAG, "d" * 32, g.VALUE_EXPANSION, "-v k=*")
    base = render(g, [a, b])
    cases = [
        # label, old text, tree keys, accept, want text keys (None: fault), want NEW count
        ("clean file is unchanged", base, [a, b], False, [a, b], 0),
        ("stale entry is deleted", render(g, [a, b, c]), [a, b], False, [a, b], 0),
        ("new entry is refused without accept", base, [a, b, c], False, [a, b], 1),
        ("new entry is written with accept", base, [a, b, c], True, [a, b, c], 1),
        ("entries are reordered to tree order", render(g, [b, a]), [a, b], False, [a, b], 0),
        ("a duplicate hit needs its own entry", render(g, [a]), [a, a], False, [a], 1),
        ("a duplicate entry with one hit is deleted", render(g, [a, a]), [a], False, [a], 0),
        # #5836: a hand-edited or extra header line is rewritten to the gate's header.
        ("a hand-edited header is restored", base.replace("byte-identical", "regen-written", 1), [a, b], False,
         [a, b], 0),
        ("an extra comment line is removed", "# hand note\n" + base, [a, b], False, [a, b], 0),
        ("malformed line refuses any rewrite", base + "tool\n", [a, b], True, None, 0),
        ("unmasked preview refuses any rewrite", base.replace("n=*", "n=hunter2"), [a, b], True, None, 0),
        ("non-waivable class refuses any rewrite", base.replace(g.UNKNOWN_TAG, "env-password-argv", 1),
         [a, b], True, None, 0),
        ("missing file starts from the header", "", [a], True, [a], 1),
        ("an array-body entry is a waivable class", render(g, [a, d]), [a, d], False, [a, d], 0),
        # F1 (round 12): a literal value kind in the file refuses any rewrite.
        ("a literal value entry refuses any rewrite", base.replace(g.VALUE_EXPANSION, g.VALUE_LITERAL, 1),
         [a, b], True, None, 0),
        ("an unknown value kind refuses any rewrite", base.replace(g.VALUE_EXPANSION, "secret", 1),
         [a, b], True, None, 0),
    ]
    bad = 0
    for label, old, now, accept, want, want_new in cases:
        text, lines, n_new = plan(g, old, now, accept)
        ok = (text is None) if want is None else (text == render(g, want) and n_new == want_new)
        if want is not None and any("hunter2" in x for x in lines):
            ok = False
        if not ok:
            print("REGEN SELF-TEST FAIL: %s: %r %r %r" % (label, text, lines, n_new), file=sys.stderr)
            bad += 1
    bad += literal_self_test(g)
    if not bad:
        print("REGEN SELF-TEST PASS: %d cases, %d literal-refusal probes" % (len(cases), len(LITERAL_PROBES)))
    return 1 if bad else 0


# F1 (round 12): fake literal values only. Each probe must reach the gate as a waivable-class
# hit with a literal value: no allowlist key, a REFUSED-LITERAL line that names it, and neither
# that line nor the hit text carries the value.
# The probes spell the operand name as N@ and the value as V@ and are assembled at run time, so
# this file's own text carries no credential-shaped operand for the gate to flag.
FAKE_VALUE = "hunter2" + "LIVE"
LITERAL_PROBES = [
    ("probe.sh", "mytool --set N@=V@\n", "api_key"),
    ("probe.sh", "mytool -v N@='V@'\n", "pw"),
    ("probe.sh", 'mytool -v N@="V@"\n', "pw"),
    ("probe.sh", "mytool -v N@=V@$X\n", "pw"),
    ("probe.sh", "args=(-v N@=\"V@\")\nmytool \"${args[@]}\"\n", "pw"),
    ("probe.md", "```bash\nmytool --variable=N@=V@\n```\n", "token"),
    ("probe.sh", "mytool -v V@N@\n", "_token"),
]
# The same commands with an expansion or a placeholder value stay waivable.
WAIVABLE_PROBES = [
    ("probe.sh", 'mytool --set N@="$KEY"\n', "api_key", "expansion"),
    ("probe.sh", "mytool -v N@=${PW}\n", "pw", "expansion"),
    ("probe.sh", "mytool -v N@='<password>'\n", "pw", "placeholder"),
    ("probe.sh", "mytool -v N@=xxxx\n", "pw", "placeholder"),
    ("probe.sh", "mytool -v ${X}N@\n", "_token", "expansion"),
]


def probe_body(body: str, name: str) -> str:
    return body.replace("N@", name).replace("V@", FAKE_VALUE)


def literal_self_test(g) -> int:
    bad = 0
    for rel, spelled, name in LITERAL_PROBES:
        body = probe_body(spelled, name)
        hits = g.scan_text(rel, body)
        refused = [k for k in (g.literal_waivable_key(h) for h in hits) if k is not None]
        keys = [k for k in (g.waivable_key(h) for h in hits) if k is not None]
        text, _lines, _n = plan(g, render(g, []), keys, True)
        named = refused_lines(refused)
        if (len(refused) != 1 or keys or text != render(g, []) or not named[0].startswith(
                "REFUSED-LITERAL: %s | " % rel) or "| literal |" not in named[0]
                or any(FAKE_VALUE in x for x in named + [h[2] for h in hits])):
            print("REGEN SELF-TEST FAIL: literal probe %r: hits %r refused %r" % (body, hits, named),
                  file=sys.stderr)
            bad += 1
    for rel, spelled, name, kind in WAIVABLE_PROBES:
        body = probe_body(spelled, name)
        keys = [k for k in (g.waivable_key(h) for h in g.scan_text(rel, body)) if k is not None]
        if len(keys) != 1 or keys[0][3] != kind:
            print("REGEN SELF-TEST FAIL: waivable probe %r: keys %r (want kind %s)" % (body, keys, kind),
                  file=sys.stderr)
            bad += 1
    return bad


def tree_keys(g):
    """(waivable keys, literal-valued keys refused by name, files scanned) in tree order."""
    hits, scanned = g.scan_paths(g.ROOT, g.tracked_files())
    hits, _listed, _stale = g.split_pending(g.ROOT, hits)
    keys = [k for k in (g.waivable_key(h) for h in hits) if k is not None]
    refused = [k for k in (g.literal_waivable_key(h) for h in hits) if k is not None]
    return keys, refused, scanned


def main(argv) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--accept-new", action="store_true", help="also write NEW entries (each is printed)")
    mode.add_argument("--check", action="store_true", help="write nothing; exit 1 if a rewrite or a NEW entry is pending")
    mode.add_argument("--self-test", action="store_true", help="run the planner on fixed cases")
    ap.add_argument("root", nargs="?", default=str(Path(__file__).resolve().parent.parent))
    a = ap.parse_args(argv[1:])
    root = Path(a.root).resolve()
    g = load_gate(root)
    if a.self_test:
        return self_test(g)
    path = root / g.ALLOW_REL
    old = path.read_text(encoding="utf-8") if path.is_file() else ""
    try:
        now, refused, scanned = tree_keys(g)
    except (RuntimeError, OSError, UnicodeDecodeError) as exc:
        print("FAIL: regen-argv-secrets-allow: scanner fault: %s" % exc, file=sys.stderr)
        return 2
    text, lines, n_new = plan(g, old, now, a.accept_new)
    lines += refused_lines(refused)
    if lines:
        print("\n".join(lines))
    if text is None:
        print("refused: fix the allowlist form first; nothing was written", file=sys.stderr)
        return 2
    if refused:
        # F1 (round 12): a literal value is never written, in any mode; the rest of the file
        # is still rewritten (outside --check) so a stale entry never outlives its line.
        if text != old and not a.check:
            path.write_text(text, encoding="utf-8")
        print("refused: %d literal value(s) named above are never allowlisted; move each value out of"
              " the command line (an environment variable, a file, or a placeholder)" % len(refused),
              file=sys.stderr)
        return 1
    if a.check:
        if text != old or n_new:
            print("FAIL: regen-argv-secrets-allow --check: %s would change (%d NEW pending)" % (g.ALLOW_REL, n_new),
                  file=sys.stderr)
            return 1
        print("PASS: regen-argv-secrets-allow --check: %d files scanned, %d entries, no change"
              % (scanned, len(now)))
        return 0
    if text != old:
        path.write_text(text, encoding="utf-8")
    if n_new and not a.accept_new:
        print("refused: %d NEW entr(ies) not written; review each line, then rerun with --accept-new" % n_new,
              file=sys.stderr)
        return 1
    print("entries %d (was %d)" % (len(now), len(g.load_allow(old)[0])))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
