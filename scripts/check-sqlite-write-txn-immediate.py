#!/usr/bin/env python3
"""Closed-world gate for #5084: no production SQLite transaction in ``src/``
may open DEFERRED.

A DEFERRED transaction that reads and then writes upgrades its lock at the
first write.  Under WAL, when another connection committed in between, that
upgrade fails immediately with SQLITE_BUSY_SNAPSHOT and ``busy_timeout`` does
not retry it (the #2250 class).  ``BEGIN IMMEDIATE`` takes the write lock at
BEGIN, where contention is retryable, so every production write transaction
must open IMMEDIATE (or EXCLUSIVE).  The one sanctioned entry point is
``crate::storage::connection::WriteTxn::begin``.

Rules (each has a mutant in ``--self-test``):
  R0  the source cannot be read with certainty (an unterminated string or
      comment, a ``cfg(test)`` module whose layout the indent cannot place):
      fail closed instead of guessing (#6154).
  R1  ``.transaction()`` / ``unchecked_transaction()`` open DEFERRED.
  R2  ``transaction_with_behavior`` / ``Transaction::new_unchecked`` /
      ``TransactionBehavior::Deferred`` must not name Deferred.
  R3  a raw ``BEGIN`` / ``BEGIN DEFERRED`` / ``BEGIN TRANSACTION`` SQL string
      or ``SQL_BEGIN_DEFERRED`` is DEFERRED.
  R4  ``WriteTxn::begin_deferred`` is DEFERRED (the helper no longer has it).
  R5  an allowlisted DEFERRED function must be read-only: its body may not
      contain a write statement (INSERT / UPDATE / DELETE / REPLACE / CREATE /
      DROP / ALTER).  A DEFERRED function that reads then writes, or writes
      first, is refused by R1-R4 (it is not allowlistable) and by R5.  The one
      exception kind is a nested savepoint guard (``link_savepoint.rs`` open),
      allowlisted because it issues SAVEPOINT only when the connection is
      already inside a transaction (``!is_autocommit()``), so it never begins
      a DEFERRED transaction and carries no write statement itself.

  R6  ``.savepoint()`` / ``savepoint_with_name`` / a raw ``SAVEPOINT`` open a
      DEFERRED transaction when no transaction is open.
  R7  (#5235) ``PRAGMA query_only`` may only be READ or set ON.  The runtime
      read-snapshot guard in ``with_read_snapshot`` sets it ON for the scope
      of the closure; source text that could turn it off would let a closure
      switch the guard off.  Positive rule: a string literal that names
      ``query_only`` (any case) passes only as the read ``PRAGMA query_only``,
      the set ``PRAGMA query_only = ON|1|TRUE|YES``, or the bare pragma name
      as the name argument of ``pragma_query_value`` / ``pragma_query`` (read)
      or of ``pragma_update`` whose value is ``"ON"`` / ``true`` / ``1``.  Any
      other spelling (OFF, 0, a variable value, a format string, a const
      holding the name) is refused unless its (file, fn) is in
      ``QUERY_ONLY_ALLOWLIST``; the one entry is the guard's own setter
      (``set_query_only``), which restores the PRIOR value.  Prose that
      mentions query_only without ``PRAGMA`` (an error message) is not SQL
      and is not checked.
  R8  an allowlisted fn listed in ``REQUIRES_AUTOCOMMIT_GUARD`` (a nested
      savepoint that is safe only because it refuses in autocommit) must have,
      at the top level of its body and BEFORE the first SAVEPOINT statement, an
      ``if <conn>.is_autocommit() { .. }`` block whose body refuses (``bail!`` or
      ``return Err``).  An inverted ``!is_autocommit()``, a guard after the
      SAVEPOINT, a commented-out or nested guard, or a block that does not
      refuse all fail.  The requirement is data, not a spelling list.

SQL text rules (R3 literals, R6 literals) read EVERY string literal of a SQLite
source file, in any case, in batches ("BEGIN; ...") and format strings
("BEGIN {m}"), whole (a multi-line literal is read to its closing quote, #6155),
wherever it sits: a let / const / static value, a format!/String::from
argument, a helper's return value, a match arm, a struct field, an argument of
any call.  Only a literal that is an argument of a MESSAGE SINK is skipped
(#6152, #6154): ``expect`` / ``expect_err`` / ``context`` / ``with_context``;
the macros ``panic!`` ``assert*!`` ``debug_assert*!`` ``unreachable!``
``todo!`` ``unimplemented!`` ``trace!/debug!/info!/warn!/error!``
``print!/println!/eprint!/eprintln!`` ``anyhow!/bail!/ensure!``
``params!/named_params!`` (``write!/writeln!`` are NOT sinks: they build SQL text); and ``format!`` / ``concat!`` when it is itself an
argument of one of those.  A literal that reaches a block ``{..}``, an array
or any other call before a sink is NOT a message and stays scanned.  Source
text is lexed once per file (strings, raw strings, byte strings, char
literals, nested block comments), so a quote anywhere cannot desynchronise a
later line.  They skip the Postgres adapter files (sqlx has its own
transaction model).

Closed world: only sites in ``ALLOWLIST`` (file, enclosing fn) pass, and each
carries a written reason.  A stale allowlist entry (no matching site) also
fails, so the list cannot rot.  Test code is skipped only by cfg: ``tests/`` is
not scanned; in ``src/`` a ``#[cfg(test)]`` / ``#[cfg(all(test, ..))]`` module
block, an external ``mod x;`` under such a cfg or declared inside such a block
(``#[path]`` honoured; #6152), and a file with ``#![cfg(test)]``.  A ``mod x;``
inside such a block whose indentation does not place it inside the block (or
any other ambiguous nesting) is reported as R0 instead of resolving a guessed
path (#6154).  No file is skipped by name and no file is cut short, so
production code after a test module is scanned.

Known limit (R5): it reads SQL literals in the allowlisted fn body only; a
write through a helper call or a caller-supplied closure is not seen by this
static check.  ``with_read_snapshot`` refuses such a write at runtime instead:
it runs the closure under ``PRAGMA query_only = ON`` (#5235), and R7 refuses
source text that could turn that pragma off.  Known limit (R7): it reads
literals; a pragma name built at runtime (escapes, ``concat!``, text read from
a file) is not seen.  The runtime guard's post-scope check refuses a scope in
which ``query_only`` was turned off and left off, or in which the change
counter, a schema cookie, ``user_version`` or ``application_id`` moved.

Python 3.9 stdlib only.  Exit 0 = clean, 1 = violation, 2 = usage error.
"""
import argparse
import bisect
import os
import re
import stat
import sys
from collections import namedtuple
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# (relative file, enclosing fn) -> reason.  Read-only snapshots, plus nested
# savepoints that refuse in autocommit (they can never open DEFERRED).
ALLOWLIST = {
    ("crates/ai-memory-security/src/governance/policy_version.rs", "with_read_snapshot"): (
        "read-only snapshot: two reads must share one view; it never writes, "
        "so there is no lock upgrade to fail"
    ),
    ("src/cli/keys.rs", "sqlite"): (
        "preview arm only: opens read-only (open_read_only) and issues plain "
        "BEGIN for a consistent read; the delete arm is BEGIN IMMEDIATE"
    ),
    ("crates/ai-memory-store-sqlite/src/storage/link_savepoint.rs", "open"): (
        "#7559 nested savepoint only: it is issued solely when "
        "`!conn.is_autocommit()` (a caller-owned WriteTxn is already open), so "
        "it never begins a DEFERRED transaction; autocommit callers skip it"
    ),
    ("crates/ai-memory-store-sqlite/src/storage/portability_sqlite.rs", "in_row_savepoint"): (
        "nested savepoint only: it refuses in autocommit (is_autocommit check "
        "before the SAVEPOINT), so it never opens a DEFERRED transaction; every "
        "caller holds WriteTxn::begin (BEGIN IMMEDIATE) and the row writes run in "
        "the caller's closure (#10029)"
    ),
}

# R7 (#5235): (relative file, enclosing fn) allowed to name ``query_only`` in a
# form other than read / set ON.  Kept apart from ALLOWLIST: a site here is not
# a read-only transaction and R5 does not apply to it.
QUERY_ONLY_ALLOWLIST = {
    ("crates/ai-memory-security/src/governance/policy_version.rs", "set_query_only"): (
        "the read-snapshot guard's own setter: sets ON for the scope and "
        "restores the PRIOR value (OFF only when it was OFF before)"
    ),
}

# Allowlisted (file, fn) sites whose safety rests on an is_autocommit() refusal
# before the first SAVEPOINT (R8).  Each key must also be in ALLOWLIST.
REQUIRES_AUTOCOMMIT_GUARD = frozenset(
    {("crates/ai-memory-store-sqlite/src/storage/portability_sqlite.rs", "in_row_savepoint")}
)

FN = re.compile(r"\bfn\s+([A-Za-z0-9_]+)")
RULES = [
    (
        "R1",
        re.compile(
            r"\.transaction\s*\(\s*\)|unchecked_transaction\s*\(\s*\)"
            r"|::\s*(?:unchecked_)?transaction\s*\("
        ),
    ),
    (
        "R2",
        re.compile(
            r"TransactionBehavior::Deferred"
            r"|transaction_with_behavior\s*\((?![^)]*(?:Immediate|Exclusive))"
            r"|Transaction::new(?:_unchecked)?\s*\((?![^)]*(?:Immediate|Exclusive))"
            r"|\bnew_unchecked\s*\((?![^)]*(?:Immediate|Exclusive))"
        ),
    ),
    ("R3", re.compile(r"SQL_BEGIN_DEFERRED|execute(?:_batch)?\s*\(\s*&?\s*concat!\s*\(")),
    ("R4", re.compile(r"WriteTxn::begin_deferred")),
    ("R6", re.compile(r"\.savepoint\s*\(\s*\)|\bsavepoint_with_name\s*\(")),
]
# R3 / R6 on the CONTENTS of string literals (SQLite files only), every literal
# of the file (#6154): a statement that starts with BEGIN and does not name
# IMMEDIATE / EXCLUSIVE, in any case, including a batch "BEGIN; ...", a format
# string "BEGIN {mode}" and a raw string; a raw SAVEPOINT outside a transaction
# opens DEFERRED.
BEGIN_SQL = re.compile(
    r"(?:^|;)\s*BEGIN(?:\s+(?:DEFERRED|TRANSACTION))*\s*(?:;|$|\{)", re.IGNORECASE
)
SAVEPOINT_SQL = re.compile(r"(?:^|;)\s*SAVEPOINT\b", re.IGNORECASE)
LIT_RULES = [("R3", BEGIN_SQL), ("R6", SAVEPOINT_SQL)]
# R7 (SQLite files only): a literal that names query_only passes only in the
# forms below; everything else (OFF, 0, a variable, a format string, a const
# holding the name) is refused outside QUERY_ONLY_ALLOWLIST.
QO_PRAGMA_SQL = re.compile(r"\bPRAGMA\s+(?:\w+\.)?query_only\b", re.IGNORECASE)
QO_READ_SQL = re.compile(r"^\s*PRAGMA\s+(?:\w+\.)?query_only\s*;?\s*$", re.IGNORECASE)
QO_ON_SQL = re.compile(
    r"^\s*PRAGMA\s+(?:\w+\.)?query_only\s*=\s*(?:ON|1|TRUE|YES)\s*;?\s*$", re.IGNORECASE
)
QO_READ_CALL = re.compile(
    r"\bpragma_query(?:_value)?\s*\(\s*(?:[^,()]|\([^()]*\))*,\s*\"query_only\"\s*,"
)
QO_ON_CALL = re.compile(
    r"\bpragma_update\s*\(\s*(?:[^,()]|\([^()]*\))*,\s*\"query_only\"\s*,\s*(?:\"ON\"|\"on\"|true|1)\s*\)"
)
STRING_LIT = re.compile(r'r#*"(?:[^"]|"(?!#))*"#*|"(?:[^"\\]|\\.)*"')
NONLITERAL_EXEC = re.compile(r"\.execute(?:_batch)?\s*\(\s*(?!\"|r#*\"|if\b)\S")
WRITE_SQL = re.compile(r"\b(?:INSERT|UPDATE|DELETE|REPLACE|CREATE|DROP|ALTER)\b", re.IGNORECASE)
# A test-only cfg: cfg(test) or cfg(all(test, ...)).  cfg(any(test, ...)) also
# compiles outside tests, so it is production code and is scanned.
TEST_CFG = re.compile(r"#\[cfg\(\s*(?:test|all\(\s*test\b[^\]]*)\s*\)\]")
MOD_DECL = re.compile(r"^\s*(?:pub(?:\([a-z]+\))?\s+)?mod\s+(\w+)\s*([;{])")
PATH_ATTR = re.compile(r'#\[path\s*=\s*"([^"]+)"\]')

# --- message sinks (#6152, #6154) -------------------------------------------
# A string literal is NOT scanned for SQL only when it is an argument of one of
# these: it is a message or a bound value, never a statement.  Everything else
# (let / const / static values, format!/String::from, helper returns, match
# arms, struct fields, arrays, closures, any other call) stays scanned.
SINK_METHODS = frozenset({"expect", "expect_err", "context", "with_context"})
SINK_MACROS = frozenset(
    {
        "panic", "assert", "assert_eq", "assert_ne", "debug_assert",
        "debug_assert_eq", "debug_assert_ne", "unreachable", "todo",
        "unimplemented", "trace", "debug", "info", "warn", "error", "print",
        "println", "eprint", "eprintln", "anyhow", "bail",
        "ensure", "params", "named_params",
    }
)
# format! / concat! only pass a literal on to whatever contains them.
WRAP_MACROS = frozenset({"format", "format_args", "concat"})
_CLOSERS = {")": "(", "]": "[", "}": "{"}
_MACRO_BEFORE = re.compile(r"([A-Za-z_]\w*)\s*!$")
_IDENT_BEFORE = re.compile(r"([A-Za-z_]\w*)$")


def _opener(masked, k, bracket):
    """Verdict for the innermost enclosing bracket ``masked[k]``: True when it
    is a message sink, False when the literal must be scanned, None when the
    walk continues outward (a grouping paren, a tuple, a format!/concat!)."""
    head = masked[max(0, k - 200) : k].rstrip()
    macro = _MACRO_BEFORE.search(head)
    if macro:
        name = macro.group(1)
        if name in SINK_MACROS:
            return True
        return None if name in WRAP_MACROS and bracket == "(" else False
    if bracket != "(":
        return False  # a block, struct body, array or index is a wall
    ident = _IDENT_BEFORE.search(head)
    if ident:
        name = ident.group(1)
        return name in SINK_METHODS and re.search(r"\.\s*" + name + r"$", head) is not None
    if head and head[-1] in ")]}>":
        return False  # a call on a computed value: unknown, scan
    return None  # grouping / tuple paren


def message_sink(masked, pos):
    """True when the literal that starts at ``masked[pos]`` is an argument of a
    message sink.  Walk the enclosing brackets outwards; fail closed (False,
    meaning "scan it") on a statement boundary, an unknown call or a mismatch."""
    stack, k = [], pos - 1
    while k >= 0:
        c = masked[k]
        if c in _CLOSERS:
            stack.append(_CLOSERS[c])
        elif c in "([{":
            if stack:
                if stack.pop() != c:
                    return False
            else:
                verdict = _opener(masked, k, c)
                if verdict is not None:
                    return verdict
        elif c == ";" and not stack:
            return False
        k -= 1
    return False


# --- lexer (#6154): one whole-file pass ---------------------------------------
# Comments, string literals (plain, raw r#".."#, byte, c-string) and char
# literals are lexed once per file, so a quote anywhere cannot desynchronise a
# later line (the old 3-line window could).  ``masked`` is the source with
# comments and char literals blanked and string bodies blanked (quotes kept),
# same length and same newlines; ``lits`` holds every string literal whole.
Lit = namedtuple("Lit", "line pos body raw")
CHAR_LIT = re.compile(r"'(?:[^'\\\n]|\\(?:x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f_]+\}|[^xu\n]))'")
_RAW_START = r'(?<![A-Za-z0-9_])(?:br|cr|r)(#*)"'
_BLOCK = re.compile(r"/\*|\*/")
_STR_END = re.compile(r'\\.|"', re.S)
_ESC = re.compile(r"\\(\r?\n[ \t\r\n]*|[nrt0\\\"']|x[0-9A-Fa-f]{2})")
_SIMPLE_ESC = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "\\": "\\", '"': '"', "'": "'"}


def _build_token(raw=True):
    parts = [r"//[^\n]*", r"/\*"] + ([_RAW_START] if raw else []) + ['"', "'"]
    return re.compile("|".join("(?:%s)" % p for p in parts))


TOKEN = _build_token()


def _blank(s):
    return re.sub(r"[^\n]", " ", s)


def _blank_block(s):
    return re.sub(r"[^\n]", " ", s)


def _blank_lit(s):
    return re.sub(r"[^\n]", " ", s)


def unescape(body):
    """The text a plain string literal denotes, for the escapes that matter to
    SQL: ``\\n`` ``\\t`` ``\\"`` and a line-continuation backslash."""

    def rep(m):
        g = m.group(1)
        if g[0] in "\r\n":
            return ""
        if g[0] == "x":
            return chr(int(g[1:], 16))
        return _SIMPLE_ESC[g]

    return _ESC.sub(rep, body)


def lex(text):
    """(masked, literals, problems) for one source text."""
    starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def line_of(off):
        return bisect.bisect_right(starts, off)

    out, lits, problems = [], [], []
    pos = last = 0
    while True:
        m = TOKEN.search(text, pos)
        if not m:
            break
        t, s = m.group(0), m.start()
        if t.startswith("//"):
            out += [text[last:s], _blank(t)]
            pos = last = m.end()
        elif t == "/*":
            depth, e = 1, m.end()
            while depth:
                b = _BLOCK.search(text, e)
                if not b:
                    problems.append((line_of(s), "unterminated block comment: fail closed"))
                    e = len(text)
                    break
                depth += 1 if b.group(0) == "/*" else -1
                e = b.end()
            out += [text[last:s], _blank_block(text[s:e])]
            pos = last = e
        elif t == "'":
            c = CHAR_LIT.match(text, s)
            if c:
                out += [text[last:s], _blank_lit(c.group(0))]
                pos = last = c.end()
            else:
                pos = m.end()  # a lifetime or loop label
        else:
            raw = t != '"'
            body_start = m.end()
            if raw:
                close = '"' + "#" * t.count("#")
                j = text.find(close, body_start)
                body_end, end = (j, j + len(close)) if j >= 0 else (len(text), len(text))
                closed = j >= 0
            else:
                close, e, closed = '"', body_start, False
                while True:
                    q = _STR_END.search(text, e)
                    if not q:
                        break
                    e = q.end()
                    if q.group(0) == '"':
                        closed = True
                        break
                body_end, end = (e - 1, e) if closed else (len(text), len(text))
            if not closed:
                problems.append((line_of(s), "unterminated string literal: fail closed"))
            body = text[body_start:body_end]
            out += [text[last:body_start], _blank_lit(body), close if closed else ""]
            lits.append(Lit(line_of(s), s, body, raw))
            pos = last = end
    out.append(text[last:])
    return "".join(out), lits, problems


class Src:
    """One lexed source file."""

    def __init__(self, text):
        self.text = text
        self.masked, self.lits, self.problems = lex(text)
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        trim = 1 if text.endswith("\n") else 0
        self.raw = text.split("\n")[: len(self.starts) - trim]
        self.lines = self.masked.split("\n")[: len(self.starts) - trim]

    def line_of(self, off):
        return bisect.bisect_right(self.starts, off)

    def fn_names(self):
        """Enclosing fn name per line (masked, so a comment cannot name one)."""
        cur, out = "?", []
        for code in self.lines:
            m = FN.search(code)
            if m:
                cur = m.group(1)
            out.append(cur)
        return out


# --- cfg(test) regions ------------------------------------------------------
def _child_dir(rel):
    """Directory that holds the child modules of the file ``rel``."""
    p = Path(rel)
    if p.name in ("mod.rs", "lib.rs", "main.rs"):
        return p.parent
    return p.parent / p.stem


def block_balanced(lines, j, k):
    """True when the braces of ``lines[j..k]`` balance, i.e. the closing brace
    found by indent really closes the module opened on line ``j``."""
    return sum(l.count("{") for l in lines[j : k + 1]) == sum(l.count("}") for l in lines[j : k + 1])


def mod_inside(stack):
    """True when the indent of a ``mod x;`` places it inside the test block."""
    return bool(stack)


def _nested_ext(rel, lines, raw, j, k, name):
    """(external files, problems) of ``mod x;`` declared inside the cfg(test)
    block ``lines[j..k]`` (#6152).  A module nested in ``mod a { mod b; }`` lives
    at ``<child dir of rel>/a/b.rs`` or ``.../a/b/mod.rs``; ``#[path]`` is
    relative to that directory.  Blocks are tracked by rustfmt indent; a layout
    the indent cannot place with certainty is a problem, never a guessed path
    (#6154)."""
    found, problems = set(), []
    if not block_balanced(lines, j, k):
        problems.append(
            (
                j + 1,
                "cfg(test) module `%s`: braces do not balance at the indent of its "
                "closing brace, nesting is ambiguous: fail closed" % name,
            )
        )
        return found, problems
    stack = [(len(lines[j]) - len(lines[j].lstrip(" ")), name)]
    for idx in range(j + 1, k + 1):
        line = lines[idx]
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        while stack and indent <= stack[-1][0]:
            stack.pop()
        m = MOD_DECL.match(line)
        if not m:
            continue
        if m.group(2) == "{":
            if line.count("{") != line.count("}"):
                stack.append((indent, m.group(1)))
            continue
        if not mod_inside(stack):
            problems.append(
                (
                    idx + 1,
                    "`mod %s;` sits inside the braces of cfg(test) module `%s` but its "
                    "indentation places it outside: ambiguous layout, fail closed"
                    % (m.group(1), name),
                )
            )
            continue
        base = _child_dir(rel).joinpath(*[n for _, n in stack])
        path_attr = None
        back = idx - 1
        while back > j and lines[back].lstrip().startswith("#["):
            pm = PATH_ATTR.search(raw[back])
            if pm:
                path_attr = pm.group(1)
            back -= 1
        if path_attr:
            found.add((base / path_attr).as_posix())
        else:
            found.add((base / (m.group(1) + ".rs")).as_posix())
            found.add((base / m.group(1) / "mod.rs").as_posix())
    return found, problems


def test_regions(rel, lines, raw):
    """(skip_line_numbers, external_test_files, problems) for one file, from
    its masked ``lines`` (``raw`` supplies ``#[path]`` values).

    A test-only cfg attribute (possibly followed by other attributes) applied
    to ``mod x { ... }`` skips that block up to its closing brace at the same
    indent (rustfmt layout); applied to ``mod x;`` it marks the external file.
    A file-level ``#![cfg(test)]`` skips the whole file.  Layout the indent
    cannot resolve is reported in ``problems`` (R0).
    """
    skip, ext, problems = set(), set(), []
    if any(re.match(r"#!\[cfg\(\s*test\s*\)\]", l.strip()) for l in lines[:40]):
        return set(range(1, len(lines) + 1)), ext, problems
    i = 0
    while i < len(lines):
        if not TEST_CFG.search(lines[i]):
            i += 1
            continue
        j, path_attr = i + 1, None
        while j < len(lines) and lines[j].lstrip().startswith("#["):
            m = PATH_ATTR.search(raw[j])
            if m:
                path_attr = m.group(1)
            j += 1
        m = MOD_DECL.match(lines[j]) if j < len(lines) else None
        if not m:
            i += 1
            continue
        name, kind = m.group(1), m.group(2)
        if kind == ";":
            base = Path(rel).parent if path_attr else _child_dir(rel)
            if path_attr:
                ext.add((base / path_attr).as_posix())
            else:
                ext.add((base / (name + ".rs")).as_posix())
                ext.add((base / name / "mod.rs").as_posix())
            i = j + 1
            continue
        indent = len(lines[j]) - len(lines[j].lstrip(" "))
        k = j
        closed = lines[j].count("{") == lines[j].count("}")  # one-line ``mod x { .. }``
        while not closed and k < len(lines):
            skip.add(k + 1)
            if k > j and lines[k].rstrip() == " " * indent + "}":
                closed = True
                break
            k += 1
        skip.add(j + 1)
        if closed and k > j:
            e, p = _nested_ext(rel, lines, raw, j, k, name)
            ext |= e
            problems += p
        if not closed:
            # Fail closed: never swallow the rest of the file silently.
            problems.append((j + 1, "unterminated cfg(test) module: fail closed"))
        for a in range(i, j):
            skip.add(a + 1)
        i = max(k, j) + 1
    return skip, ext, problems


def scan(files, srcs=None):
    """files: {rel_path: text}.  Returns sorted [(rel, line, fn, rule, text)].

    No file is skipped by name and no file is cut short: only test-only cfg
    regions and test-only external modules are skipped.  Every string literal
    of a SQLite file is read, whole, unless it is a message-sink argument.
    """
    if srcs is None:
        srcs = {rel: Src(text) for rel, text in files.items()}
    regions, ext, hits = {}, set(), []
    for rel, src in srcs.items():
        sk, ex, bad = test_regions(rel, src.lines, src.raw)
        regions[rel] = sk
        ext |= ex
        for n, msg in sorted(bad + src.problems):
            hits.append((rel, n, "?", "R0", msg))
    for rel in sorted(srcs):
        if rel in ext:
            continue
        src, skip = srcs[rel], regions[rel]
        fns = src.fn_names()
        cands = {}  # line -> (priority, rule); one hit per line, rule order wins

        def note(n, prio, rule):
            if n not in skip and (n not in cands or prio < cands[n][0]):
                cands[n] = (prio, rule)

        for prio, (rule, rx) in enumerate(RULES):
            for mm in rx.finditer(src.masked):
                note(src.line_of(mm.start()), prio, rule)
        # SQL-text rules (R3 literal, R6 literal) apply to SQLite code only;
        # the Postgres adapter (sqlx) has its own transaction model.
        if not _is_postgres_adapter(rel):
            for lit in src.lits:
                if lit.line in skip or message_sink(src.masked, lit.pos):
                    continue
                body = lit.body if lit.raw else unescape(lit.body)
                for off, (rule, rx) in enumerate(LIT_RULES):
                    if rx.search(body):
                        note(lit.line, len(RULES) + off, rule)
                        break
            if R7_ON:
                lits_by_line = {}
                for lit in src.lits:
                    lits_by_line.setdefault(lit.line, []).append(lit.body if lit.raw else unescape(lit.body))
                for n, bodies in lits_by_line.items():
                    if n not in skip and n not in cands and query_only_refused(src.raw, n, bodies):
                        note(n, len(RULES) + len(LIT_RULES), "R7")
        for n in sorted(cands):
            hits.append((rel, n, fns[n - 1], cands[n][1], src.raw[n - 1].strip()))
    return sorted(hits, key=lambda h: (h[0], h[1], h[3]))


# Mutant switch for the self-test (dropping R7 must go silent).
R7_ON = True


def _strip_line_comment(raw):
    in_str = False
    esc = False
    for i, ch in enumerate(raw):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "/" and i + 1 < len(raw) and raw[i + 1] == "/":
                return raw[:i]
    return raw


def query_only_refused(lines, n, bodies):
    """True when line ``n`` (1-based) holds a string literal naming query_only
    that is not a read or a set-ON form."""
    # SQL that names the pragma, or the bare pragma name (any case).  Prose
    # that merely mentions query_only (an error message) is neither.
    sql = [b for b in bodies if QO_PRAGMA_SQL.search(b)]
    bare = [b for b in bodies if b.strip().lower() == "query_only"]
    if any(not (QO_READ_SQL.match(b) or QO_ON_SQL.match(b)) for b in sql):
        return True
    if any(b != "query_only" for b in bare):
        return True
    if not bare:
        return False
    # A bare "query_only" passes only as the name argument of a read call or
    # a set-ON call, and that call must cover THIS line's literal (a read
    # call on a neighbouring line cannot excuse it).  rustfmt may split the
    # call: read it from 3 lines above to 2 below.
    code = _strip_line_comment(lines[n - 1])
    before = [_strip_line_comment(l).strip() for l in lines[max(0, n - 4) : n - 1]]
    after = [_strip_line_comment(l).strip() for l in lines[n : n + 2]]
    head = " ".join(before + [""]) if before else ""
    window = head + code.strip() + " " + " ".join(after)
    lo, hi = len(head), len(head) + len(code.strip())
    calls = [m.span() for rx in (QO_READ_CALL, QO_ON_CALL) for m in rx.finditer(window)]
    for occ in re.finditer(r'"query_only"', window):
        if lo <= occ.start() < hi and not any(s <= occ.start() and occ.end() <= e for s, e in calls):
            return True
    return False


def fn_span(lines, name):
    """(first, last) line indexes of ``fn name`` up to its closing brace at the
    same indent, or None."""
    for i, code in enumerate(lines):
        if not re.search(r"\bfn\s+" + re.escape(name) + r"\b", code):
            continue
        if "{" in code and code.count("{") == code.count("}"):
            return i, i
        indent = len(code) - len(code.lstrip(" "))
        for j in range(i + 1, len(lines)):
            if lines[j].rstrip() == " " * indent + "}":
                return i, j
        return i, len(lines) - 1
    return None


STRING_LIT = re.compile(r'r(#*)"[\s\S]*?"\1|"(?:[^"\\]|\\.)*"')


def _mask(text):
    """Same-length copy of ``text`` with string-literal contents and block
    comments blanked, so brace and keyword scans only see code."""
    out = list(text)
    for m in STRING_LIT.finditer(text):
        for k in range(m.start() + 1, m.end() - 1):
            if out[k] != "\n":
                out[k] = "_"
    masked = "".join(out)
    for m in re.finditer(r"/\*.*?\*/", masked, re.DOTALL):
        for k in range(m.start(), m.end()):
            if out[k] != "\n":
                out[k] = " "
    return "".join(out)


GUARD_IF = re.compile(r"\bif\s+(?:&?\*?\w+\s*\.\s*)+is_autocommit\s*\(\s*\)\s*\{")
REFUSAL = re.compile(r"\bbail\s*!|\breturn\s+Err\s*\(")


def _strip_line_comment(line):
    in_str = False
    esc = False
    for i, ch in enumerate(line):
        if esc:
            esc = False
            continue
        if in_str:
            if ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "/" and i + 1 < len(line) and line[i + 1] == "/":
                return line[:i]
    return line


def autocommit_guard_error(body_lines):
    """None when the fn body refuses in autocommit before its first SAVEPOINT,
    else a short reason.  ``body_lines`` is the fn's raw source lines."""
    text = "\n".join(_strip_line_comment(l) for l in body_lines)
    masked = _mask(text)
    positions = [
        m.start()
        for m in STRING_LIT.finditer(text)
        if SAVEPOINT_SQL.search(re.sub(r'^r#*"|"#*$|^"|"$', "", m.group(0)))
    ]
    positions += [
        m.start()
        for m in re.finditer(r"\.savepoint\s*\(|\bsavepoint_with_name\s*\(", masked)
    ]
    if not positions:
        return "no SAVEPOINT statement found in the fn body"
    first = min(positions)
    start = masked.find("{")
    for g in GUARD_IF.finditer(masked, 0, first):
        depth = masked.count("{", start, g.start()) - masked.count("}", start, g.start())
        if depth != 1:
            continue  # not at the top level of the fn body
        d, k = 1, g.end()
        while k < len(masked) and d:
            d += (masked[k] == "{") - (masked[k] == "}")
            k += 1
        if k > first:
            continue  # the block does not end before the SAVEPOINT
        if REFUSAL.search(masked, g.end(), k):
            return None
    return (
        "missing top-level `if <conn>.is_autocommit() { bail!/return Err }` "
        "guard before the first SAVEPOINT"
    )


def evaluate(files, allowlist, qo_allowlist=None, guarded=frozenset()):
    qo_allowlist = qo_allowlist or {}
    srcs = {rel: Src(text) for rel, text in files.items()}
    hits = scan(files, srcs)
    used, qo_used, bad = set(), set(), []
    for rel, n, fn, rule, text in hits:
        key = (rel, fn)
        if rule == "R7":
            # R7 has its own allowlist; ALLOWLIST never excuses it.
            if key in qo_allowlist:
                qo_used.add(key)
            else:
                bad.append((rel, n, fn, rule, text))
            continue
        if key in allowlist:
            used.add(key)
        else:
            bad.append((rel, n, fn, rule, text))
    for rel, fn in sorted(used):
        src = srcs[rel]
        defs = [l for l in src.lines if re.search(r"\bfn\s+" + re.escape(fn) + r"\b", l)]
        if len(defs) != 1:
            bad.append((rel, 0, fn, "R5", "allowlisted fn name defined %d times in file" % len(defs)))
        span = fn_span(src.lines, fn)
        if span is None:
            continue
        a, b = span
        rows = set()
        for idx in range(a, b + 1):
            # SQL passed by name (a const or variable) cannot be proven read-only.
            if NONLITERAL_EXEC.search(src.lines[idx]):
                rows.add(idx + 1)
        for lit in src.lits:
            if a + 1 <= lit.line <= b + 1:
                body = lit.body if lit.raw else unescape(lit.body)
                if WRITE_SQL.search(body):
                    rows.add(lit.line)
        for n in sorted(rows):
            bad.append((rel, 0, fn, "R5", src.raw[n - 1].strip()))
    for rel, fn in sorted(qo_used):
        src = srcs[rel]
        defs = [l for l in src.lines if re.search(r"\bfn\s+" + re.escape(fn) + r"\b", l)]
        if len(defs) != 1:
            bad.append((rel, 0, fn, "R7", "allowlisted fn name defined %d times in file" % len(defs)))
    for rel, fn in sorted(used & set(guarded)):
        span = fn_span(srcs[rel].lines, fn)
        body_lines = srcs[rel].raw[span[0] : span[1] + 1] if span is not None else []
        err = autocommit_guard_error(body_lines)
        if err:
            bad.append((rel, 0, fn, "R8", "%s fn %s: %s" % (rel, fn, err)))
    for key in sorted(set(guarded) - set(allowlist)):
        bad.append((key[0], 0, key[1], "R8", "guarded fn %s is not in ALLOWLIST" % (key,)))
    stale = sorted(k for k in allowlist if k not in used)
    stale += sorted(k for k in qo_allowlist if k not in qo_used)
    return bad, stale, len(hits)


def _src_rel(rel):
    parts = rel.split("/")
    if len(parts) >= 2 and parts[0] == "src":
        return "/".join(parts[1:])
    if len(parts) >= 4 and parts[0] == "crates" and parts[2] == "src":
        return "/".join(parts[3:])
    return rel


def _is_postgres_adapter(rel):
    norm = rel.replace("\\", "/")
    if norm.startswith("crates/ai-memory-store-postgres/src/"):
        return True
    rel_in_src = _src_rel(rel)
    return (
        rel_in_src == "store/postgres.rs"
        or rel_in_src.startswith("store/postgres/")
        or rel_in_src.startswith("store/postgres_")
    )


def _probe_dir(path):
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ValueError("cannot stat %s: %s" % (path, exc))
    if stat.S_ISLNK(st.st_mode):
        raise ValueError("symlink refused: %s" % path)
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError("%s is not a directory" % path)
    try:
        os.stat(os.path.join(str(path), "."))
        entries = sorted(os.listdir(path))
    except OSError as exc:
        raise ValueError("unreadable or non-searchable directory %s: %s" % (path, exc))
    return entries


def _walk_rs_tree(scan_dir):
    out = []
    stack = [Path(scan_dir)]
    while stack:
        cur = stack.pop()
        entries = _probe_dir(cur)
        sub_dirs = []
        for name in entries:
            full = cur / name
            try:
                st = os.lstat(full)
            except OSError as exc:
                raise ValueError("cannot stat %s: %s" % (full, exc))
            if stat.S_ISLNK(st.st_mode):
                raise ValueError("symlink refused: %s" % full)
            if stat.S_ISDIR(st.st_mode):
                sub_dirs.append(full)
            elif stat.S_ISREG(st.st_mode):
                try:
                    with open(full, "rb"):
                        pass
                except OSError as exc:
                    raise ValueError("unreadable file %s: %s" % (full, exc))
                if name.endswith(".rs"):
                    out.append(full)
            else:
                raise ValueError("non-regular entry refused: %s" % full)
        for sd in reversed(sub_dirs):
            stack.append(sd)
    return sorted(out)


def load_tree(root):
    root_path = Path(root)
    files = {}
    rs_paths = list(_walk_rs_tree(root_path / "src"))
    crates_dir = root_path / "crates"
    if os.path.lexists(crates_dir):
        for member in _probe_dir(crates_dir):
            member_path = crates_dir / member
            _probe_dir(member_path)
            member_src = member_path / "src"
            if os.path.lexists(member_src):
                rs_paths.extend(_walk_rs_tree(member_src))
    for p in sorted(rs_paths):
        files[p.relative_to(root_path).as_posix()] = p.read_text(encoding="utf-8")
    return files


def _probes():
    """Run every red/green probe against the current engine.

    Returns (failures, counts)."""
    allow = {("src/ok.rs", "ro"): "probe"}

    def run(text, name="src/x.rs"):
        return evaluate({name: text}, allow)

    failures, counts = [], {"green": 0, "red": 0, "mutant": 0}

    def expect(label, cond):
        counts[label.split(":", 1)[0]] = counts.get(label.split(":", 1)[0], 0) + 1
        if not cond:
            failures.append(label)

    green = {
        "WriteTxn::begin": "fn f(c: &Connection) {\n let t = WriteTxn::begin(c)?;\n}\n",
        "immediate behavior": (
            "fn f(c: &Connection) {\n"
            " let t = Transaction::new_unchecked(c, TransactionBehavior::Immediate)?;\n}\n"
        ),
        "begin immediate sql": 'fn f(c: &Connection) {\n c.execute_batch("BEGIN IMMEDIATE")?;\n}\n',
        "exclusive behavior": (
            "fn f(c: &Connection) {\n"
            " let t = c.transaction_with_behavior(TransactionBehavior::Exclusive)?;\n}\n"
        ),
        "comment mention": "fn f() {\n // unchecked_transaction() was DEFERRED\n}\n",
        "string text": 'fn f() {\n let _ = "see BEGIN IMMEDIATE docs";\n}\n',
        "cfg(test) module": (
            "fn f() {}\n#[cfg(test)]\nmod tests {\n fn t(c: &Connection) { c.unchecked_transaction(); }\n}\n"
        ),
    }
    for label, text in green.items():
        bad, stale, _ = run(text)
        expect("green:" + label, not bad)
    bad, stale, _ = evaluate(
        {"src/ok.rs": "fn ro(c: &Connection) {\n let t = c.unchecked_transaction()?;\n}\n"}, allow
    )
    expect("green:allowlisted", not bad and not stale)
    files = {
        "src/a.rs": "#[cfg(test)]\nmod hidden;\nfn real() {}\n",
        "src/a/hidden.rs": "fn t(c: &Connection) { c.unchecked_transaction(); }\n",
        "src/m/mod.rs": "#[cfg(all(test, feature = \"sal\"))]\n#[path = \"x_tests.rs\"]\nmod x;\n",
        "src/m/x_tests.rs": "fn t(c: &Connection) { c.unchecked_transaction(); }\n",
        "src/whole.rs": "#![cfg(test)]\nfn t(c: &Connection) { c.unchecked_transaction(); }\n",
    }
    bad, _, _ = evaluate(files, {})
    expect("green:cfg(test) external mod / path attr / file-level cfg skipped", not bad)

    red = {
        "R1 transaction()": ("R1", "fn f(c: &mut Connection) {\n let t = c.transaction()?;\n}\n"),
        "R1 unchecked": ("R1", "fn f(c: &Connection) {\n let t = c.unchecked_transaction()?;\n}\n"),
        "R2 Deferred": (
            "R2",
            "fn f(c: &mut Connection) {\n"
            " let t = c.transaction_with_behavior(TransactionBehavior::Deferred)?;\n}\n",
        ),
        "R2 new_unchecked default": (
            "R2",
            "fn f(c: &Connection) {\n let t = Transaction::new_unchecked(c, behavior)?;\n}\n",
        ),
        "R3 BEGIN": ("R3", 'fn f(c: &Connection) {\n c.execute_batch("BEGIN")?;\n}\n'),
        "R3 BEGIN DEFERRED": ("R3", 'fn f(c: &Connection) {\n c.execute_batch("BEGIN DEFERRED;")?;\n}\n'),
        "R3 const": ("R3", "fn f(c: &Connection) {\n c.execute_batch(SQL_BEGIN_DEFERRED)?;\n}\n"),
        "R3 conditional": (
            "R3",
            'fn f(c: &Connection, d: bool) {\n c.execute_batch(if d { "BEGIN IMMEDIATE" } else { "BEGIN" })?;\n}\n',
        ),
        "R4 begin_deferred": ("R4", "fn f(c: &Connection) {\n let t = WriteTxn::begin_deferred(c)?;\n}\n"),
        "R2 Transaction::new var": ("R2", "fn f(c: &mut Connection) {\n let t = Transaction::new(c, b)?;\n}\n"),
        "R3 lowercase begin": ("R3", 'fn f(c: &Connection) {\n c.execute_batch("begin;")?;\n}\n'),
        "R3 batch": ("R3", 'fn f(c: &Connection) {\n c.execute_batch("BEGIN; UPDATE t SET a = 1; COMMIT;")?;\n}\n'),
        "R3 format": ("R3", 'fn f(c: &Connection) {\n c.execute_batch(&format!("BEGIN {m}"))?;\n}\n'),
        "R1 UFCS": ("R1", "fn f(c: &Connection) {\n let t = rusqlite::Connection::unchecked_transaction(c)?;\n}\n"),
        "R1 split line": ("R1", "fn f(c: &Connection) {\n let t = c\n .unchecked_transaction(\n )?;\n}\n"),
        "R1 after raw string with //": (
            "R1",
            'fn f(c: &Connection) {\n let s = r#"a"b//"#; let t = c.unchecked_transaction()?;\n}\n',
        ),
        "R3 concat": ("R3", 'fn f(c: &Connection) {\n c.execute_batch(concat!("BEG", "IN"))?;\n}\n'),
        "R6 savepoint": ("R6", "fn f(c: &mut Connection) {\n let s = c.savepoint()?;\n}\n"),
        "R6 SAVEPOINT sql": ("R6", 'fn f(c: &Connection) {\n c.execute_batch("SAVEPOINT sp")?;\n}\n'),
    }
    # no file is skipped by name, and code after a test module is scanned
    bad, _, _ = run("fn f(c: &Connection) {\n c.unchecked_transaction();\n}\n", "src/model_attest.rs")
    expect("red:file named *test* is scanned", len(bad) == 1)
    text = (
        "#[cfg(test)]\nmod tests {\n    fn t(c: &Connection) { c.unchecked_transaction(); }\n}\n"
        "fn after(c: &Connection) {\n c.unchecked_transaction();\n}\n"
    )
    bad, _, _ = run(text)
    expect("red:code after a test module is scanned", [b[2] for b in bad] == ["after"])
    # #5754: in a non-mod.rs file `#[cfg(test)] mod x;` is src/<stem>/x.rs,
    # so a same-named production sibling src/x.rs is still scanned.
    bad = scan(
        {
            "src/foo.rs": "#[cfg(test)]\nmod bar;\npub fn x() {}\n",
            "src/bar.rs": "fn prod(c: &Connection) {\n c.unchecked_transaction();\n}\n",
            "src/foo/bar.rs": "fn t(c: &Connection) {\n c.unchecked_transaction();\n}\n",
        }
    )
    expect("red:non-mod.rs child module resolves to <stem>/x.rs", [h[0] for h in bad] == ["src/bar.rs"])
    bad = scan({"src/mod.rs": "#[cfg(test)]\nmod bar;\n", "src/bar.rs": "fn t(c: &Connection) {\n c.unchecked_transaction();\n}\n"})
    expect("green:mod.rs child module is the external test file", not bad)
    bad = scan({"src/a.rs": "#[cfg(test)]\nmod tests;\n\nfn p(c: &Connection) {\n c.unchecked_transaction();\n}\n"})
    expect("red:code after a bare mod tests; is scanned", [h[2] for h in bad] == ["p"])
    # R5 reads write keywords in any case
    for kw in ("insert into t values (1)", "Update t set a = 1", "delete from t"):
        text = 'fn ro(c: &Connection) {\n let t = c.unchecked_transaction()?;\n c.execute("%s", [])?;\n}\n' % kw
        bad, _, _ = evaluate({"src/ok.rs": text}, allow)
        expect("red:R5 lowercase write " + kw.split()[0], [b[3] for b in bad] == ["R5"])
    # R5: a second fn with the allowlisted name, and SQL passed by name, fail
    text = "fn ro(c: &Connection) {\n let t = c.unchecked_transaction()?;\n}\nmod m {\n fn ro() {}\n}\n"
    bad, _, _ = evaluate({"src/ok.rs": text}, allow)
    expect("red:R5 allowlisted name defined twice", [b[3] for b in bad] == ["R5"])
    text = "fn ro(c: &Connection) {\n let t = c.unchecked_transaction()?;\n t.execute(SQL_X, [])?;\n}\n"
    bad, _, _ = evaluate({"src/ok.rs": text}, allow)
    expect("red:R5 SQL by name", [b[3] for b in bad] == ["R5"])
    # a comment cannot name the enclosing fn (allowlist spoof)
    text = "fn ro(c: &Connection) {}\nfn w(c: &Connection) {\n // like fn ro\n c.unchecked_transaction();\n}\n"
    bad, _, _ = evaluate({"src/ok.rs": text}, allow)
    expect("red:comment cannot spoof allowlisted fn", [b[2] for b in bad] == ["w"])
    for label, (rule, text) in red.items():
        bad, _, _ = run(text)
        expect("red:" + label, len(bad) == 1 and bad[0][3] == rule)
    # R5: an allowlisted DEFERRED function that writes is refused, whichever
    # order it reads and writes in; a read-only one stays green.
    for label, body in (
        (
            "read-then-write",
            'let r = c.query_row("SELECT 1", [], |_| Ok(()))?;\n c.execute("INSERT INTO t VALUES (1)", [])?;\n',
        ),
        ("write-first", 'c.execute("UPDATE t SET a = 1", [])?;\n'),
    ):
        text = "fn ro(c: &Connection) {\n let t = c.unchecked_transaction()?;\n " + body + "}\n"
        bad, _, _ = evaluate({"src/ok.rs": text}, allow)
        expect("red:R5 allowlisted " + label, [b[3] for b in bad] == ["R5"])
    text = 'fn ro(c: &Connection) {\n let t = c.unchecked_transaction()?;\n c.query_row("SELECT 1", [], |_| Ok(()))?;\n}\n'
    bad, _, _ = evaluate({"src/ok.rs": text}, allow)
    expect("green:R5 read-only allowlisted", not bad)
    # a non-allowlisted DEFERRED read-then-write / write-first fn is refused
    for label, body in (
        ("read-then-write", 'c.query_row("SELECT 1", [], |_| Ok(()))?; c.execute("DELETE FROM t", [])?;'),
        ("write-first", 'c.execute("INSERT INTO t VALUES (1)", [])?;'),
    ):
        bad, _, _ = run("fn f(c: &Connection) {\n let t = c.unchecked_transaction()?;\n " + body + "\n}\n")
        expect("red:DEFERRED " + label + " refused", len(bad) == 1 and bad[0][3] == "R1")
    # --- round 2 (#5231 #5232 #5233 #5234 + review mutants) ---
    for label, text in (
        ("R1 UFCS generic path", "fn f(c: &mut Connection) {\n let t = rusqlite::Connection::transaction(&mut c)?;\n}\n"),
        ("R1 UFCS split after ::", "fn f(c: &Connection) {\n let t = Connection::\n unchecked_transaction(c)?;\n}\n"),
        ("R1 call after a char literal quote", "fn f(c: &Connection) {\n let q = '\"'; let t = c.unchecked_transaction()?;\n}\n"),
        ("R3 multi-line literal", 'fn f(c: &Connection) {\n c.execute_batch("BEGIN;\n UPDATE t SET a = 1;\n COMMIT;")?;\n}\n'),
        ("R3 raw string BEGIN", 'fn f(c: &Connection) {\n c.execute_batch(r#"BEGIN"#)?;\n}\n'),
        ("R3 mixed case", 'fn f(c: &Connection) {\n c.execute_batch("Begin Deferred")?;\n}\n'),
    ):
        bad, _, _ = run(text)
        expect("red:" + label, len(bad) == 1)
    text = (
        "#[cfg(test)]\nmod t { fn a(c: &Connection) { c.unchecked_transaction(); } }\n"
        "fn after(c: &Connection) {\n c.unchecked_transaction();\n}\n"
    )
    bad, _, _ = run(text)
    expect("red:code after a one-line cfg(test) mod is scanned", [b[2] for b in bad] == ["after"])
    bad, _, _ = run("#[cfg(test)]\nmod tests {\n fn t() {}\nfn after() {}\n")
    expect("red:unterminated cfg(test) module fails closed (R0)", [b[3] for b in bad] == ["R0"])
    bad, _, _ = run("fn f(c: &Connection) {\n let s = \"begin transaction docs\";\n}\n", "src/store/postgres.rs")
    expect("green:postgres adapter prose is not SQLite SQL", not bad)
    bad, _, _ = run("fn f() {\n let q = '\"'; // c.unchecked_transaction()\n}\n")
    expect("green:char-literal quote then comment is a comment", not bad)
    # a production file whose name contains 'test' is scanned (#5234)
    for name in ("crates/ai-memory-security/src/identity/attest.rs", "crates/ai-memory-store-sqlite/src/storage/model_attest.rs", "src/peer_attestation.rs"):
        bad, _, _ = run("fn f(c: &Connection) {\n c.unchecked_transaction();\n}\n", name)
        expect("red:" + name + " is scanned", len(bad) == 1)
    # --- R8: autocommit guard before the first SAVEPOINT (#10413 F6) ---
    gkey = ("src/sp.rs", "sp")
    gallow = {gkey: "probe"}

    def run8(text, guarded=frozenset({gkey})):
        return evaluate({"src/sp.rs": text}, gallow, guarded=guarded)[0]

    def fixture(guard):
        return (
            "pub fn sp(conn: &Connection) -> Result<()> {\n" + guard
            + '    conn.execute_batch("SAVEPOINT s")?;\n    Ok(())\n}\n'
        )

    bail = '        anyhow::bail!("refused");\n'
    g_ok = "    if conn.is_autocommit() {\n" + bail + "    }\n"
    reason = (
        "src/sp.rs fn sp: missing top-level `if <conn>.is_autocommit() "
        "{ bail!/return Err }` guard before the first SAVEPOINT"
    )
    real_rel = "crates/ai-memory-store-sqlite/src/storage/portability_sqlite.rs"
    real_key = (real_rel, "in_row_savepoint")
    real_path = ROOT / real_rel
    if real_path.is_file():
        real = real_path.read_text(encoding="utf-8")
        real_guard = (
            "    if conn.is_autocommit() {\n"
            '        anyhow::bail!("row savepoint refused: no BEGIN IMMEDIATE transaction is open (#5084)");\n'
            "    }\n"
        )
        rd = {real_key: "probe"}
        gg = frozenset({real_key})
        bad, _, _ = evaluate({real_rel: real}, rd, guarded=gg)
        expect("green:R8 real in_row_savepoint carries its guard", not bad)
        if real_guard in real:
            no_guard = real.replace(real_guard, "", 1)
            bad, _, _ = evaluate({real_rel: no_guard}, rd, guarded=gg)
            expect(
                "red:R8 real fn with the guard deleted",
                [(b[2], b[3], b[4]) for b in bad]
                == [
                    (
                        "in_row_savepoint",
                        "R8",
                        real_rel + " fn in_row_savepoint: " + reason.split(": ", 1)[1],
                    )
                ],
            )
            bad, _, _ = evaluate({real_rel: no_guard}, rd, guarded=frozenset())
            expect("mutant:R8 data dropped goes silent (requirement is load-bearing)", not bad)
            inv = real_guard.replace("if conn", "if !conn")
            bad, _, _ = evaluate({real_rel: real.replace(real_guard, inv, 1)}, rd, guarded=gg)
            expect("red:R8 real fn with the guard inverted", [b[3] for b in bad] == ["R8"])
            sav = '    conn.execute_batch("SAVEPOINT import_row")?;\n'
            moved = no_guard.replace(sav, sav + real_guard, 1)
            bad, _, _ = evaluate({real_rel: moved}, rd, guarded=gg)
            expect("red:R8 real fn with the guard after the SAVEPOINT", [b[3] for b in bad] == ["R8"])
        else:
            expect("red:R8 real guard text not found in " + real_rel, False)
    else:
        expect("red:R8 real file missing: " + real_rel, False)
    expect("green:R8 guard before SAVEPOINT", not run8(fixture(g_ok)))
    expect(
        "green:R8 return Err(anyhow::anyhow!(..)) form",
        not run8(fixture('    if conn.is_autocommit() {\n        return Err(anyhow::anyhow!("refused"));\n    }\n')),
    )
    expect(
        "green:R8 multi-line guard",
        not run8(fixture('    if conn\n        .is_autocommit()\n    {\n        bail!("refused");\n    }\n')),
    )
    for label, guard in (
        ("guard removed", ""),
        ("guard inverted", "    if !conn.is_autocommit() {\n" + bail + "    }\n"),
        ("guard block does not refuse", "    if conn.is_autocommit() {\n        log();\n    }\n"),
        ("guard commented out", "    // if conn.is_autocommit() {\n    //" + bail.strip() + "\n    // }\n"),
        ("guard in block comment", "    /* if conn.is_autocommit() {\n" + bail + "    } */\n"),
        ("guard nested one level down", "    if cond {\n" + g_ok.replace("\n    ", "\n        ") + "    }\n"),
        ("guard only in a string", '    let _ = "if conn.is_autocommit() { bail!(1) }";\n'),
    ):
        bad = run8(fixture(guard))
        expect("red:R8 " + label, [(b[3], b[4]) for b in bad] == [("R8", reason)])
    after = (
        "pub fn sp(conn: &Connection) -> Result<()> {\n"
        '    conn.execute_batch("SAVEPOINT s")?;\n' + g_ok + "    Ok(())\n}\n"
    )
    bad = run8(after)
    expect("red:R8 guard after the SAVEPOINT", [(b[3], b[4]) for b in bad] == [("R8", reason)])
    bad = run8(fixture(g_ok), frozenset({gkey, ("src/gone.rs", "g")}))
    expect("red:R8 guarded key missing from ALLOWLIST", [b[3] for b in bad] == ["R8"])
    expect("green:R8 fn not listed in the data is unchanged", not run8(fixture(""), frozenset()))
    # --- #6152: the BEGIN literal rule reads SQL argument positions only ---
    for label, text in (
        ("expect(\"begin\")", 'fn f(c: &Connection) {\n let t = WriteTxn::begin(c).expect("begin");\n}\n'),
        ("expect(\"BEGIN\")", 'fn f(c: &Connection) {\n let t = WriteTxn::begin(c).expect("BEGIN");\n}\n'),
        ("expect(\"begin a ..\")", 'fn f(c: &Connection) {\n let t = WriteTxn::begin(c).expect("begin a write txn");\n}\n'),
        ("panic message", 'fn f() {\n panic!("begin");\n}\n'),
        ("assert message", 'fn f(a: u8) {\n assert_eq!(a, 1, "begin");\n}\n'),
        ("split expect", 'fn f(c: &Connection) {\n let t = WriteTxn::begin(c)\n .expect(\n "begin",\n );\n}\n'),
        ("param value", 'fn f(c: &Connection) {\n c.execute("INSERT INTO t(a) VALUES (?1)", params!["begin"])?;\n}\n'),
    ):
        bad, _, _ = run(text)
        expect("green:#6152 message literal is not SQL: " + label, not bad)
    for label, text in (
        ("prepare", 'fn f(c: &Connection) {\n let s = c.prepare("BEGIN")?;\n}\n'),
        ("prepare_cached", 'fn f(c: &Connection) {\n let s = c.prepare_cached("BEGIN")?;\n}\n'),
        ("query_row", 'fn f(c: &Connection) {\n c.query_row("BEGIN", [], |_| Ok(()))?;\n}\n'),
        ("execute split line", 'fn f(c: &Connection) {\n c.execute(\n "BEGIN",\n [],\n )?;\n}\n'),
        ("const item", 'const OPEN: &str = "BEGIN";\nfn f() {}\n'),
        ("static item", 'static OPEN: &str = "BEGIN DEFERRED";\nfn f() {}\n'),
        ("let binding", 'fn f(c: &Connection) {\n let sql = "BEGIN";\n c.execute_batch(sql)?;\n}\n'),
    ):
        bad, _, _ = run(text)
        expect("red:#6152 SQL position still fires: " + label, len(bad) == 1 and bad[0][3] == "R3")
    # --- #6152: `mod x;` declared inside a cfg(test) block is test code ---
    # (src/daemon_runtime.rs declares escalate_under_write_lock_4116_tests so)
    deferred = "fn t(c: &Connection) { c.unchecked_transaction(); }\n"
    for label, files, flagged in (
        (
            "inline block in a non-mod.rs file",
            {
                "src/foo.rs": "#[cfg(test)]\nmod t {\n    mod inner;\n    fn h() {}\n}\nfn prod() {}\n",
                "src/foo/t/inner.rs": deferred,
            },
            [],
        ),
        (
            "inline block in a mod.rs file, <name>/mod.rs layout",
            {
                "src/m/mod.rs": "#[cfg(test)]\nmod t {\n    mod inner;\n}\n",
                "src/m/t/inner/mod.rs": deferred,
            },
            [],
        ),
        (
            "two levels of nesting",
            {
                "src/foo.rs": "#[cfg(test)]\nmod t {\n    mod u {\n        mod inner;\n    }\n}\n",
                "src/foo/t/u/inner.rs": deferred,
            },
            [],
        ),
        (
            "a sibling outside the test mod directory is still scanned",
            {
                "src/foo.rs": "#[cfg(test)]\nmod t {\n    mod inner;\n}\n",
                "src/foo/t/inner.rs": deferred,
                "src/foo/inner.rs": deferred,
            },
            ["src/foo/inner.rs"],
        ),
        (
            "mod x; after the test block closes is not test code",
            {
                "src/foo.rs": "#[cfg(test)]\nmod t {\n    fn h() {}\n}\nmod inner;\n",
                "src/foo/inner.rs": deferred,
            },
            ["src/foo/inner.rs"],
        ),
    ):
        got = sorted({h[0] for h in scan(files)})
        expect("red:#6152 nested mod in cfg(test): " + label, got == flagged)
    # --- #6154 review R2 (F1): every literal is read; only message sinks skip ---
    # Decision (single correct answer, fail closed; no vote): the base gate read
    # every string literal, and the #6152 narrowing to SQL argument positions let
    # DEFERRED statements escape.  Keep the base behaviour and exempt only
    # literals that are arguments of message sinks.
    f_open = "fn f(c: &Connection) -> Result<()> {\n%s\n    Ok(())\n}\n"
    for label, text in (
        ("let String::from", f_open % '    let sql = String::from("BEGIN");\n    c.execute_batch(&sql)?;'),
        ("let to_string", f_open % '    let sql = "BEGIN".to_string();\n    c.execute_batch(&sql)?;'),
        ("as_str chain", f_open % '    let sql = String::from("BEGIN");\n    c.execute_batch(sql.as_str())?;'),
        ("helper fn returns literal", "fn open_sql() -> &'static str {\n    \"BEGIN\"\n}\n"),
        ("helper fn one-line return", "fn open_sql() -> &'static str { \"BEGIN\" }\n"),
        ("pub(crate) const", 'pub(crate) const OPEN: &str = "BEGIN";\n'),
        ("pub(in path) const", 'pub(in crate::storage) const OPEN: &str = "BEGIN";\n'),
        ("const wrapped by rustfmt", 'const OPEN_AND_LOG: &str =\n    "BEGIN";\n'),
        ("let wrapped by rustfmt", f_open % '    let sql =\n        "BEGIN";\n    c.execute_batch(sql)?;'),
        ("UFCS execute_batch", f_open % '    rusqlite::Connection::execute_batch(c, "BEGIN")?;'),
        ("UFCS split", f_open % '    rusqlite::Connection::execute_batch(\n        c,\n        "BEGIN",\n    )?;'),
        ("query_row_and_then", f_open % '    c.query_row_and_then("BEGIN", [], |_| Ok::<(), rusqlite::Error>(()))?;'),
        ("prepare_with_flags", f_open % '    c.prepare_with_flags("BEGIN", PrepFlags::empty())?;'),
        ("Batch::new", f_open % '    let mut b = rusqlite::Batch::new(c, "BEGIN");'),
        ("helper wrapper arg", f_open % '    exec(c, "BEGIN")?;'),
        ("if expr let", f_open % '    let sql = if ro { "BEGIN" } else { "BEGIN IMMEDIATE" };\n    c.execute_batch(sql)?;'),
        (
            "match arm",
            f_open % '    let sql = match m {\n        Mode::Read => "BEGIN",\n        Mode::Write => "BEGIN IMMEDIATE",\n    };\n    c.execute_batch(sql)?;',
        ),
        ("reassign mut", f_open % '    let mut sql = "SELECT 1";\n    sql = "BEGIN";\n    c.execute_batch(sql)?;'),
        ("struct field", f_open % '    let s = Stmt { sql: "BEGIN" };\n    c.execute_batch(s.sql)?;'),
        ("array of statements", f_open % '    for s in ["BEGIN", "INSERT INTO t VALUES (1)"] {\n        c.execute(s, [])?;\n    }'),
        ("format! in let", f_open % '    let sql = format!("BEGIN {}", mode);\n    c.execute_batch(&sql)?;'),
        ("format! arg literal in execute_batch", f_open % '    c.execute_batch(&format!("{}", "BEGIN"))?;'),
        ("closure return", f_open % '    let open = || "BEGIN";\n    c.execute_batch(open())?;'),
        ("Some(literal)", f_open % '    let sql = Some("BEGIN");\n    c.execute_batch(sql.unwrap_or_default())?;'),
        ("write! builds SQL", f_open % '    let mut sql = String::new();\n    write!(sql, "BEGIN")?;\n    c.execute_batch(&sql)?;'),
        ("writeln! builds SQL", f_open % '    let mut sql = String::new();\n    writeln!(sql, "BEGIN;")?;\n    c.execute_batch(&sql)?;'),
        ("write! to a writer", f_open % '    write!(f, "BEGIN")?;'),
        ("writeln! to a writer", f_open % '    writeln!(f, "begin")?;'),
        ("write! literal argument", f_open % '    let mut sql = String::new();\n    write!(sql, "{}", "BEGIN")?;\n    c.execute_batch(&sql)?;'),
        ("String::from SAVEPOINT", f_open % '    let s = String::from("SAVEPOINT a");\n    c.execute_batch(&s)?;'),
        ("plain fn named info (not a macro)", f_open % '    info(c, "BEGIN")?;'),
        ("free fn named expect (not a method)", f_open % '    expect("BEGIN");'),
        ("block inside assert!", f_open % '    assert!({ let s = "BEGIN"; c.execute_batch(s).is_ok() });'),
        ("unknown call inside a sink", f_open % '    panic!("{}", exec(c, "BEGIN"));'),
        ("let inside a closure passed to context", f_open % '    r.with_context(|| { let s = "BEGIN"; s })?;'),
    ):
        rule = "R6" if "SAVEPOINT" in text else "R3"
        bad, _, _ = run(text)
        expect("red:#6154 F1 literal escapes the SQL-position rule: " + label, [b[3] for b in bad] == [rule])
    for label, text in (
        ("expect", 'let t = WriteTxn::begin(c).expect("begin");'),
        ("expect_err", 'let e = WriteTxn::begin(c).expect_err("BEGIN");'),
        ("context", 'let t = WriteTxn::begin(c).context("BEGIN")?;'),
        ("with_context", 'let t = WriteTxn::begin(c).with_context(|| format!("begin {}", n))?;'),
        ("expect(&format!)", 'let t = WriteTxn::begin(c).expect(&format!("BEGIN {}", n));'),
        ("panic!", 'panic!("BEGIN");'),
        ("assert!", 'assert!(ok, "begin");'),
        ("assert_eq!", 'assert_eq!(a, 1, "BEGIN");'),
        ("assert_ne!", 'assert_ne!(a, 1, "begin;");'),
        ("debug_assert!", 'debug_assert!(ok, "begin");'),
        ("debug_assert_eq!", 'debug_assert_eq!(a, 1, "BEGIN");'),
        ("unreachable!", 'unreachable!("begin");'),
        ("todo!", 'todo!("BEGIN");'),
        ("unimplemented!", 'unimplemented!("begin");'),
        ("trace!", 'trace!("BEGIN");'),
        ("debug!", 'debug!("begin");'),
        ("info!", 'info!("BEGIN");'),
        ("warn!", 'warn!("begin");'),
        ("error!", 'error!("BEGIN");'),
        ("tracing::info!", 'tracing::info!("BEGIN");'),
        ("print!", 'print!("BEGIN");'),
        ("println!", 'println!("begin");'),
        ("eprint!", 'eprint!("BEGIN");'),
        ("eprintln!", 'eprintln!("begin");'),
        ("anyhow!", 'return Err(anyhow!("BEGIN"));'),
        ("bail!", 'bail!("begin");'),
        ("ensure!", 'ensure!(ok, "BEGIN");'),
        ("params!", 'c.execute("INSERT INTO t(a) VALUES (?1)", params!["BEGIN"])?;'),
        ("named_params!", 'c.execute("INSERT INTO t(a) VALUES (:a)", named_params! {":a": "begin"})?;'),
        ("format! inside panic!", 'panic!("{}", format!("BEGIN {}", n));'),
        ("rustfmt-wrapped expect", 'let t = WriteTxn::begin(c)\n        .expect(\n            "BEGIN",\n        );'),
    ):
        bad, _, _ = run("fn f(c: &Connection) {\n    %s\n}\n" % text)
        expect("green:#6154 F1 message sink literal is not SQL: " + label, not bad)
    # --- #6154 review R2 (F2): one whole-file literal pass, no 3-line window ---
    for label, text in (
        (
            "multi-line SQL execute closing within 3 lines, then BEGIN",
            'fn f(c: &Connection) -> Result<()> {\n    c.execute(\n        "UPDATE t SET a = 1\n'
            '         WHERE b = 2\n         AND c = 3\n         AND d = 4",\n        [],\n    )?;\n'
            '    c.execute_batch("BEGIN")?;\n    Ok(())\n}\n',
        ),
        ("char literal quote on the line above", "fn f(c: &Connection) {\n    let q = '\"';\n    c.execute_batch(\"BEGIN\")?;\n}\n"),
        (
            "open multi-line string above",
            'fn f(c: &Connection) {\n    let note = "line one\n        line two";\n    c.execute_batch("BEGIN")?;\n}\n',
        ),
        (
            "raw string with a quote above",
            'fn f(c: &Connection) {\n    let s = r#"a"b"#;\n    c.execute_batch("BEGIN")?;\n}\n',
        ),
        ("escaped quote above", 'fn f(c: &Connection) {\n    let s = "a\\"";\n    c.execute_batch("BEGIN")?;\n}\n'),
        ("byte string with a quote above", 'fn f(c: &Connection) {\n    let s = b"\\"";\n    c.execute_batch("BEGIN")?;\n}\n'),
        (
            "block comment with a quote above",
            'fn f(c: &Connection) {\n    /* it"s */\n    c.execute_batch("BEGIN")?;\n}\n',
        ),
    ):
        bad, _, _ = run(text)
        expect("red:#6154 F2 unbalanced quote outside the window: " + label, [b[3] for b in bad] == ["R3"])
    for label, text in (
        ("escaped newline before BEGIN", f_open % '    c.execute_batch("PRAGMA x = 1;\\nBEGIN")?;'),
        ("tab escape after BEGIN", f_open % '    c.execute_batch("BEGIN\\t;")?;'),
    ):
        bad, _, _ = run(text)
        expect("red:#6154 r3 F2 escapes are decoded: " + label, [b[3] for b in bad] == ["R3"])
    for label, text in (
        ("block comment holding code", f_open % "    /* c.unchecked_transaction() */"),
        ("block comment holding a BEGIN call", f_open % '    /* c.execute_batch("BEGIN")?; */'),
    ):
        bad, _, _ = run(text)
        expect("green:#6154 r3 F2 " + label + " is not code", not bad)
    bad, _, _ = run("fn f() {\n    let s = \"c.unchecked_transaction()\";\n}\n")
    expect("green:#6154 F2 code-looking text inside a string literal is not code", not bad)
    # --- #6155 (closed by the whole-literal read): a multi-line literal is read whole ---
    for label, text in (
        ("raw const, BEGIN on the 2nd line", 'const S: &str = r#"\nBEGIN;\nINSERT INTO t VALUES (1);\n"#;\n'),
        ("plain string batch", 'fn f(c: &Connection) {\n    c.execute_batch("\n        BEGIN;\n        COMMIT;")?;\n}\n'),
        ("statement after a semicolon on line 2", 'fn f(c: &Connection) {\n    c.execute_batch("PRAGMA x = 1;\n BEGIN")?;\n}\n'),
    ):
        bad, _, _ = run(text)
        expect("red:#6155 multi-line literal read whole: " + label, [b[3] for b in bad] == ["R3"])
    bad, _, _ = run('const S: &str = r#"\nBEGIN IMMEDIATE;\nINSERT INTO t VALUES (1);\n"#;\n')
    expect("green:#6155 multi-line BEGIN IMMEDIATE batch", not bad)
    # --- #6154 review R2 (F3): ambiguous mod layout in a cfg(test) block fails closed ---
    deferred = "fn t(c: &Connection) { c.unchecked_transaction(); }\n"
    for label, files in (
        (
            "mod x; at the block indent, non-rustfmt",
            {
                "src/a.rs": "#[cfg(test)]\nmod tests {\nmod helpers;\n}\n",
                "src/a/tests/helpers.rs": deferred,
                "src/a/helpers.rs": deferred,
            },
        ),
        (
            "mod x; left of the block indent",
            {
                "src/a.rs": "    #[cfg(test)]\n    mod tests {\n  mod helpers;\n    }\n",
                "src/a/tests/helpers.rs": deferred,
                "src/a/helpers.rs": deferred,
            },
        ),
        (
            "mod x; closing brace missing before the next item",
            {
                "src/a.rs": "#[cfg(test)]\nmod tests {\n    mod u {\n        fn h() {}\n}\n",
                "src/a/tests/u.rs": deferred,
            },
        ),
    ):
        got = {(h[0], h[3]) for h in scan(files)}
        expect("red:#6154 F3 ambiguous cfg(test) layout is a violation: " + label, ("src/a.rs", "R0") in got)
    got = sorted({h[0] for h in scan({
        "src/a.rs": "#[cfg(test)]\nmod tests {\n        mod helpers;\n}\n",
        "src/a/tests/helpers.rs": deferred,
    })})
    expect("green:#6154 F3 mod x; indented deeper than the block is test code", got == [])
    got = sorted({h[0] for h in scan({
        "src/lib.rs": "mod prod;\n#[cfg(test)]\n#[path = \"unit_tests.rs\"]\nmod unit;\n",
        "src/prod.rs": deferred,
        "src/unit_tests.rs": deferred,
    })})
    expect("red:#6154 F3 mod x; outside a cfg(test) block is scanned, #[path] honoured", got == ["src/prod.rs"])
    # stale allowlist entry must fail
    _, stale, _ = evaluate({"src/x.rs": "fn f() {}\n"}, allow)
    expect("red:stale allowlist", stale == [("src/ok.rs", "ro")])
    # allowlist is keyed by fn: same file, other fn still fails
    bad, _, _ = evaluate(
        {"src/ok.rs": "fn other(c: &Connection) {\n c.unchecked_transaction();\n}\n"}, allow
    )
    expect("red:allowlist scoped to fn", len(bad) == 1)
    # --- R7 (#5235): query_only may only be read or set ON ---
    qo_green = {
        "read sql": 'fn f(c: &Connection) {\n let q: i64 = c.query_row("PRAGMA query_only", [], |r| r.get(0))?;\n}\n',
        "read call": 'fn f(c: &Connection) {\n c.pragma_query_value(None, "query_only", |r| r.get::<_, i64>(0))?;\n}\n',
        "read call db name": 'fn f(c: &Connection) {\n c.pragma_query_value(Some(DatabaseName::Main), "query_only", |r| r.get::<_, i64>(0))?;\n}\n',
        "read call split": 'fn f(c: &Connection) {\n c.pragma_query_value(\n None,\n "query_only",\n |r| r.get::<_, i64>(0),\n )?;\n}\n',
        "set ON call": 'fn f(c: &Connection) {\n c.pragma_update(None, "query_only", "ON")?;\n}\n',
        "set ON call db name": 'fn f(c: &Connection) {\n c.pragma_update(Some(DatabaseName::Main), "query_only", "ON")?;\n}\n',
        "set true call": 'fn f(c: &Connection) {\n c.pragma_update(None, "query_only", true)?;\n}\n',
        "set ON sql": 'fn f(c: &Connection) {\n c.execute_batch("PRAGMA query_only = ON")?;\n}\n',
        "comment": "fn f() {\n // PRAGMA query_only = OFF is refused\n}\n",
        "prose message": 'fn f() {\n let e = "could not restore query_only; left read-only";\n}\n',
    }
    for label, text in qo_green.items():
        bad, _, _ = run(text)
        expect("green:R7 " + label, not bad)
    qo_red = {
        "set OFF call": 'fn f(c: &Connection) {\n c.pragma_update(None, "query_only", false)?;\n}\n',
        "set \"OFF\" call": 'fn f(c: &Connection) {\n c.pragma_update(None, "query_only", "OFF")?;\n}\n',
        "set variable": 'fn f(c: &Connection, v: bool) {\n c.pragma_update(None, "query_only", v)?;\n}\n',
        "OFF sql": 'fn f(c: &Connection) {\n c.execute_batch("PRAGMA query_only = OFF")?;\n}\n',
        "0 sql lowercase": 'fn f(c: &Connection) {\n c.execute_batch("pragma QUERY_ONLY=0")?;\n}\n',
        "format string": 'fn f(c: &Connection) {\n c.execute_batch(&format!("PRAGMA query_only = {v}"))?;\n}\n',
        "const name": 'const Q: &str = "query_only";\nfn f(c: &Connection) {\n c.pragma_update(None, Q, false)?;\n}\n',
        "OFF next to a read": (
            'fn f(c: &Connection) {\n let v = c.pragma_query_value(None, "query_only", |r| r.get::<_, i64>(0))?;\n'
            ' c.pragma_update(None, "query_only", 0)?;\n}\n'
        ),
        "bare name upper case": 'fn f(c: &Connection) {\n c.pragma_update(None, "QUERY_ONLY", false)?;\n}\n',
        "batch ON then OFF": 'fn f(c: &Connection) {\n c.execute_batch("PRAGMA query_only = ON; PRAGMA query_only = OFF")?;\n}\n',
    }
    for label, text in qo_red.items():
        bad, _, _ = run(text)
        expect("red:R7 " + label, len(bad) == 1 and bad[0][3] == "R7")
    qo_allow = {("src/ok.rs", "setter"): "probe"}
    setter = 'fn setter(c: &Connection, v: bool) {\n c.pragma_update(None, "query_only", v)?;\n}\n'
    bad, stale, _ = evaluate({"src/ok.rs": setter}, {}, qo_allow)
    expect("green:R7 allowlisted setter", not bad and not stale)
    bad, _, _ = evaluate({"src/ok.rs": setter}, {("src/ok.rs", "setter"): "probe"})
    expect("red:R7 not excused by the transaction ALLOWLIST", [b[3] for b in bad] == ["R7"])
    _, stale, _ = evaluate({"src/ok.rs": "fn f() {}\n"}, {}, qo_allow)
    expect("red:R7 stale allowlist", stale == [("src/ok.rs", "setter")])
    twice = setter + "mod m {\n fn setter(c: &Connection) {\n c.pragma_update(None, \"query_only\", false)?;\n }\n}\n"
    bad, _, _ = evaluate({"src/ok.rs": twice}, {}, qo_allow)
    expect("red:R7 allowlisted name defined twice",
           [(b[3], b[1]) for b in bad] == [("R7", 0)])
    bad, _, _ = run(qo_red["set OFF call"], "src/store/postgres.rs")
    expect("green:R7 postgres adapter not scanned", not bad)
    return failures, counts


def _never(*_args, **_kw):
    return False


def _always(*_args, **_kw):
    return True


def _identity(s):
    return s


def self_test():
    """Red/green probes against the real engine, then mutants: each one breaks a
    single mechanism and must make at least one probe fail (killed)."""
    failures, counts = _probes()
    g = globals()
    full_rules, full_lit = list(RULES), list(LIT_RULES)

    def drop_rule(rule):
        def patch():
            g["RULES"] = [r for r in full_rules if r[0] != rule]
            g["LIT_RULES"] = [r for r in full_lit if r[0] != rule]

        return patch

    mutants = [("rule %s dropped" % r, drop_rule(r)) for r, _ in full_rules]
    mutants += [
        ("R5 write-keyword scan removed", lambda: g.update(WRITE_SQL=re.compile(r"(?!)"))),
        ("R5 SQL-by-name check removed", lambda: g.update(NONLITERAL_EXEC=re.compile(r"(?!)"))),
        ("R7 query_only guard removed", lambda: g.update(R7_ON=False)),
        ("sink-skip removed (every literal scanned)", lambda: g.update(message_sink=_never)),
        ("sink-skip widened (every literal skipped)", lambda: g.update(message_sink=_always)),
        ("escape decoding removed", lambda: g.update(unescape=_identity)),
        ("block-comment blanking removed", lambda: g.update(_blank_block=_identity)),
        ("literal blanking removed", lambda: g.update(_blank_lit=_identity)),
        ("raw-string handling removed", lambda: g.update(TOKEN=_build_token(raw=False))),
        ("char-literal handling removed", lambda: g.update(CHAR_LIT=re.compile(r"(?!)"))),
        ("ambiguous-mod guard removed (indent placement)", lambda: g.update(mod_inside=_always)),
        ("ambiguous-mod guard removed (brace balance)", lambda: g.update(block_balanced=_always)),
    ]
    saved = {k: g[k] for k in (
        "RULES", "LIT_RULES", "WRITE_SQL", "NONLITERAL_EXEC", "R7_ON", "message_sink",
        "_blank_lit", "_blank_block", "unescape", "TOKEN", "CHAR_LIT", "mod_inside", "block_balanced",
    )}
    killed = 0
    try:
        for label, patch in mutants:
            patch()
            try:
                got, _ = _probes()
            finally:
                g.update(saved)
            if got:
                killed += 1
            else:
                failures.append("mutant survived (no probe fails): " + label)
    finally:
        g.update(saved)
    if failures:
        for f in failures:
            print("SELF-TEST FAIL: " + f, file=sys.stderr)
        return 1
    print(
        "self-test ok: %d green, %d red probes, %d/%d mutants killed, %d rules"
        % (counts["green"], counts["red"], killed, len(mutants), len(RULES) + 2)
    )
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--self-test", action="store_true", help="run red/green probes and mutants")
    ap.add_argument("--root", default=str(ROOT), help="repository root (default: this checkout)")
    args = ap.parse_args(argv)
    if args.self_test:
        return self_test()
    root = Path(args.root)
    try:
        tree_files = load_tree(root)
    except (OSError, ValueError) as exc:
        print("check-sqlite-write-txn-immediate: %s" % exc, file=sys.stderr)
        return 2
    bad, stale, total = evaluate(tree_files, ALLOWLIST, QUERY_ONLY_ALLOWLIST, REQUIRES_AUTOCOMMIT_GUARD)
    for rel, n, fn, rule, text in bad:
        if rule == "R0":
            print("%s:%d: [R0] layout or lexing cannot be resolved with certainty: %s" % (rel, n, text))
            continue
        why = (
            "allowlisted read-only fn contains a write"
            if rule == "R5"
            else "query_only may only be read or set ON (#5235 read-snapshot guard)"
            if rule == "R7"
            else "allowlisted savepoint fn lacks its autocommit refusal"
            if rule == "R8"
            else (
                "DEFERRED transaction (use WriteTxn::begin, or "
                "Transaction::new_unchecked(.., TransactionBehavior::Immediate) "
                "where a &Transaction is required, #5084)"
            )
        )
        print("%s:%d: [%s] fn %s: %s: %s" % (rel, n, rule, fn, why, text))
    for rel, fn in stale:
        print("stale allowlist entry (no matching site): %s fn %s" % (rel, fn))
    if bad or stale:
        return 1
    print("check-sqlite-write-txn-immediate: ok (%d allowlisted site(s): read-only snapshots and the guarded savepoint)" % total)
    return 0


if __name__ == "__main__":
    sys.exit(main())
