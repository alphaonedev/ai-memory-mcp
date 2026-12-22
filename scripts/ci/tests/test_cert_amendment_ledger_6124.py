#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Issue #6124: the rule (B) amendment ledger of scripts/check_cert_expiry.py.

THE INVARIANT (every range, every cert-doc byte content).
  1. While STATUS is EXPIRED/VOID at both ends and a section 7 watched path or an
     AI_MEMORY_FED_* identifier changed, the gate passes IFF the head doc holds one or more
     NEW dated amendment records (absent at the range start) whose names together are
     exactly the changed watched paths and identifiers. A missing name, an extra name, a
     record before the date floor or after the judged commit date, or an edited, reordered
     or removed earlier record fails with an exact reason line.
  2. The ledger is append-only: every record present at the range start is byte-identical
     at the head, in the same order (checked on every path that touches the doc).
  3. An amendment never discharges the certification: STATUS stays EXPIRED/VOID and LIVE
     behaviour is unchanged.
  4. While STATUS stays EXPIRED/VOID, setting or changing the bound SHA is refused;
     dropping it stays a voiding record (#6774 option B, narrowed).
  5. Anything the parser does not positively recognise in or around the ledger region is a
     refusal with a line number (fail closed), never a pass or a crash; an unreadable git
     object is a refusal.

Every case builds its own scratch repository under .local-runs/ (never /tmp). The
hostile table runs each construct through the whole gate (check_change) and asserts
rc 1 and the exact reason line.
"""
import datetime
import importlib.util
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock
from pathlib import Path


def _load_workflow_annotation():
    """The shared module at WA_RELATIVE_PATH from this file's real directory, by path only, never through
    sys.path; every name in WA_REQUIRED must be a callable of it (#9365, one shape in every script)."""
    import importlib.util
    import os
    path = os.path.normpath(os.path.join(os.path.dirname(os.path.realpath(__file__)), WA_RELATIVE_PATH))
    loaded = sys.modules.get("workflow_annotation")
    if loaded is not None and os.path.realpath(getattr(loaded, "__file__", None) or "") == path:
        module = loaded
    else:
        spec = importlib.util.spec_from_file_location("workflow_annotation", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)  # absent, unreadable or broken: it raises here, the try below catches it
    missing = [name for name in WA_REQUIRED if not callable(getattr(module, name, None))]
    if missing:
        raise AttributeError("workflow_annotation.py lacks " + ", ".join(missing))
    if loaded is None:
        sys.modules["workflow_annotation"] = module
    return module


# The one shared-module load shape of scripts/ (#9365, ruling bcd0a15c; LoaderShape pins it).
WA_PROG = "test_cert_amendment_ledger_6124"
WA_RELATIVE_PATH = "../workflow_annotation.py"
WA_REQUIRED = ("out",)
WA_EXIT_LOAD_REFUSED = 3  # a failed shared-module load; no other meaning in this script
WA_ERROR_TO_STDERR = False

try:
    wa = _load_workflow_annotation()
except (Exception, SystemExit) as exc:  # any failed load: one fixed line built without the module, then exit
    wa_cause = type(exc).__name__
    print("%s: refused: shared module workflow_annotation.py next to the script cannot be loaded (%s)"
          % (WA_PROG, wa_cause if wa_cause.isidentifier() else "BaseException"), file=sys.stderr, flush=True)
    print("::error title=test_cert_amendment_ledger_6124 refused::test_cert_amendment_ledger_6124: refused: shared module workflow_annotation.py"
          " next to the script cannot be loaded",
          file=sys.stderr if WA_ERROR_TO_STDERR else sys.stdout, flush=True)
    sys.exit(WA_EXIT_LOAD_REFUSED)

HARNESS_ROOT = Path(__file__).resolve().parents[3]
GATE_PATH = HARNESS_ROOT / "scripts" / "check_cert_expiry.py"
SCRATCH_ROOT = HARNESS_ROOT / ".local-runs"
SCRATCH_PREFIX = "cert-amendment-6124."
CERT_REL = "docs/compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md"
MARKER = "## Amendment ledger (rule B, append-only)"
GATE_PREFIX = "check-cert-expiry"
MOD_RS = "src/federation/mod.rs"
PEER_RS = "src/federation/peer.rs"
RECV_RS = "src/handlers/federation_receive.rs"
SIGN_RS = "src/handlers/federation_signing_check.rs"
CONFIG_RS = "src/config.rs"
UNRELATED_RS = "src/unrelated.rs"
LIVE_ID = "AI_MEMORY_FED_REQUIRE_SIG"
NEW_ID = "AI_MEMORY_FED_NEW_KNOB"
DAY = "2026-11-13"
LATER_DAY = "2026-11-14"
BEFORE_FLOOR_DAY = "2026-11-12"
FUTURE_DAY = "2099-01-01"
DOC_LIMIT_BYTES = 8 * 1024 * 1024
LINE_LIMIT_BYTES = 256
PARSE_BOUND_S = 5.0
BIG_LEDGER_LINES = 100_000
BIG_LINE_BYTES = 10 * 1024 * 1024
LONG_LINE_BYTES = 1024 * 1024
GENERATIVE_SEED = 6124
GENERATIVE_ROUNDS = 300
GIT_TIMEOUT_S = 60
# F6: every scratch commit carries this fixed date unless a case overrides it, and the
# gate's clock (cert.utc_today) is pinned to RUNNER_TODAY, so no row reads the wall clock.
FIXED_GIT_DATE = "2026-11-13T12:00:00+00:00"
RUNNER_TODAY = datetime.date(2026, 11, 13)
NAME_POOL = (f"- id: {LIVE_ID}", f"- id: {NEW_ID}", f"- path: {MOD_RS}", f"- path: {PEER_RS}",
             f"- path: {RECV_RS}", f"- path: {SIGN_RS}")
# Lines that are invalid in EVERY ledger parser state, so an injected one must be refused
# at exactly its own line number.
ALWAYS_BAD_LINES = (
    "garbage", "  ", "<!-- hidden -->", "[ref]: https://example.invalid", "```", "~~~",
    "> - path: src/federation/mod.rs", "#### Amendment 2026-11-13", "### amendment 2026-11-13",
    "- id: ai_memory_fed_lower", "- path: src/federation/mod.rs ", "- path: src/unrelated.rs",
    "### Amendment 2026-13-01", " ", "\x0c", "​", " ", "‮", "***",
    "- path:  src/federation/mod.rs", "    - path: src/federation/mod.rs", "===", "---",
)
# #6124 round 1 (NOTICE-FIX-9274-r1). Literal texts, never read from the gate, so a gate
# that lacks them fails on the assertion and not on an AttributeError.
ITEM_ORDER = "'- id:' lines before '- path:' lines, each group in ascending byte order, no duplicates"
PATH_RESTRICTION = ("A '- path:' item names one section 7 watched path spelled in printable ASCII "
                    "with no space; a watched path outside that form cannot be named and needs a "
                    "re-issue.")
STATUS_LINE_NO = 7
BIND_LINE_NO = 5
FROZEN_LINE = (
    f"{GATE_PREFIX}: ERROR — the STATUS line at {CERT_REL}:{STATUS_LINE_NO} is frozen while the "
    "certification is not LIVE: on an amendment pass it must be byte-identical to the range "
    "start (only the status word may change, between VOID and EXPIRED); put the reason for the "
    "change in the amendment ledger record (#6124, 3-agent vote 71472661) (fail-closed)")
DUPLICATE_3556 = ("has two or more STATUS banner lines; the gate reads exactly one and will not "
                  "guess which is the banner")
UNPARSEABLE_3556 = "has no parseable STATUS line"
BINDS_DUPLICATE_3556 = ("has two or more Binds-to lines; the gate reads exactly one and will not "
                        "guess which SHA the LIVE claim binds to")
MALFORMED_3556 = ("does not carry exactly one STATUS banner line and at most one Binds-to line "
                  "(parsed: {parsed})")
STRICT_STATUS_SECOND = "a second STATUS line under the strict grammar"
STRICT_BINDS_SECOND = "a second Binds-to line under the strict grammar"
LOOSE_STATUS = "a STATUS-like line the strict grammar does not read"
LOOSE_BINDS = "a Binds-like line the strict grammar does not read"
NO_STRICT_STATUS = "no STATUS line under the strict grammar"
PRE_LINE_LIMIT_BYTES = 4096
# B-3 / B-5: the five probed status strings, each refused as malformed (never read as VOID).
PROBED_STATUS = ("**VOIDED as of", "**VOID-LIVE as of", "**void as of", "**VOIDLIVE as of",
                 "**VOID (LIVE re-issued) as of")
HOMOGLYPH_E = "Ε"  # GREEK CAPITAL LETTER EPSILON, looks like E
HOMOGLYPH_O = "Ο"  # GREEK CAPITAL LETTER OMICRON, looks like O
ZERO_WIDTH = "​"
PRE_REGION_LINES = (10_000, 100_000, 1_000_000)
BIG_BINDS_BYTES = 100_000
BIG_EMPHASIS_LINES = 100_000
FAST_BOUND_S = 1.0
OVER_CAP_PAD = 9 * 1024 * 1024
# #6124 round 2, 3-agent vote (71472661) v9274-detector option B. Literal texts.
REGION_FROZEN_LINE = (
    GATE_PREFIX + ": ERROR — the pre-marker region of " + CERT_REL + " (everything above the '"
    + MARKER + "' line) is frozen while the certification is VOID or EXPIRED at both ends: it "
    "must be byte-identical to the range start (only the status word of the one STATUS line may "
    "change, between VOID and EXPIRED), and differs at " + CERT_REL + ":{line}; put the change "
    "in a new amendment ledger record or re-issue the certification as LIVE (#6124, 3-agent "
    "vote (71472661) v9274-detector) (fail-closed)")
REGION_MARKERS_LINE = (
    GATE_PREFIX + ": ERROR — the {side} of the range holds the '" + MARKER + "' line {count} "
    "times, so its pre-marker region of " + CERT_REL + " is not defined (#6124) (fail-closed)")
NON_ASCII_LETTER = "a non-ASCII letter the head detector does not read"
ITEM_BANNER = "an item line that reads like a STATUS or Binds-to line"


def _load_gate():
    spec = importlib.util.spec_from_file_location("cert_expiry_gate_6124", str(GATE_PATH))
    module = importlib.util.module_from_spec(spec)
    sys.modules["cert_expiry_gate_6124"] = module
    spec.loader.exec_module(module)
    return module


cert = _load_gate()
# W-4 (#9321): the gate's own clock, captured before any cell pins it (None on a gate without it).
REAL_UTC_TODAY = getattr(cert, "utc_today", None)


def head_doc(status="VOID", binds=None, status_suffix=""):
    """The cert doc in the real shape: SPDX comment on line 1, a quoted STATUS banner,
    a fenced block, prose quoting the word Amendment, and a closing GFM table."""
    bind_line = (f"**Binds to:** `{binds}` (fixture bind)" if binds
                 else "The certification is bound to no commit (voided).")
    lines = [
        "<!-- Copyright 2026 AlphaOne LLC / SPDX-License-Identifier: Apache-2.0 -->",
        "",
        "# Enterprise federation certification (fixture)",
        "",
        bind_line,
        "",
        f"> ## STATUS — **{status} as of 2026-01-01**{status_suffix}",
        "> The certification makes no live claim; `<id>.pub` stays quoted.",
        "",
        "```rust",
        "example <code> block",
        "```",
        "",
        "> Amendment (2026-08-29, history). Quoted prose, not a record.",
        "",
        "| caveat | disposition |",
        "|---|---|",
        "| F1 | closed |",
        "",
    ]
    return "\n".join(lines) + "\n"


def record(date, *items):
    return f"\n### Amendment {date}\n\n" + "".join(f"{item}\n" for item in items)


def path_item(rel):
    return f"- path: {rel}"


def id_item(ident):
    return f"- id: {ident}"


def with_ledger(doc, *records, pre=""):
    return doc + pre + MARKER + "\n" + "".join(records)


def line_no(text, exact):
    for index, line in enumerate(text.split("\n"), 1):
        if line == exact:
            return index
    raise AssertionError(f"line {exact!r} not in the fixture")


def line_after(text):
    """1-based number of the first line after TEXT (which ends with a line feed)."""
    return text.count("\n") + 1


def region_first_diff(base, head):
    """#9303 test oracle, independent of the gate: the 1-based first line where HEAD's lines
    above its first exact MARKER line (its whole doc without one) differ from BASE's, or None.
    A BASE with no marker is followed by one blank line when HEAD has one (D-2). Only for a
    BASE that ends in a line feed and never flips its status word (B-2 never applies)."""
    def lines(text):
        raw = text if isinstance(text, bytes) else text.encode("utf-8")
        out = []
        for part in raw.split(b"\n")[:-1]:
            if part == MARKER.encode("ascii"):
                break
            out.append(part)
        return out
    base_bytes = base if isinstance(base, bytes) else base.encode("utf-8")
    head_bytes = head if isinstance(head, bytes) else head.encode("utf-8")
    assert base_bytes.endswith(b"\n"), "oracle needs a base ending in a line feed"
    marker = b"\n" + MARKER.encode("ascii") + b"\n"
    want, got = lines(base_bytes), lines(head_bytes)
    if marker not in b"\n" + base_bytes and marker in b"\n" + head_bytes \
            and not base_bytes.endswith(b"\n\n"):
        want.append(b"")
    for number, (old, new) in enumerate(zip(want, got), 1):
        if old != new:
            return number
    if len(want) == len(got):
        return None
    return min(len(want), len(got)) + 1


def line_no_last(text, exact, before):
    """1-based number of the last line equal to EXACT above the line equal to BEFORE."""
    lines = text.split("\n")
    stop = lines.index(before)
    return max(i for i in range(stop) if lines[i] == exact) + 1


def ledger_error(text):
    """(reason, line) of the head-side LedgerError the parser raises, or None."""
    try:
        cert.parse_ledger(text.encode("utf-8") if isinstance(text, str) else text, "head")
    except cert.LedgerError as exc:
        return exc.reason, exc.line
    return None


def reason_line(reason, line=None, side="head"):
    where = f"at {CERT_REL}:{line}" if line else f"in {CERT_REL}"
    return f"{GATE_PREFIX}: ERROR — amendment ledger ({side}): {reason} {where} (fail-closed)"


def banner_line(reason, line=None, side="head"):
    """The first line of an I1 (clean-banner precondition) refusal."""
    where = f"at {CERT_REL}:{line}" if line else f"in {CERT_REL}"
    return f"{GATE_PREFIX}: ERROR — banner ({side}): {reason} {where} (fail-closed)"


def nth_line_no(text, exact, nth):
    """1-based number of the NTH (1-based) line equal to EXACT."""
    hits = [i for i, line in enumerate(text.split("\n"), 1) if line == exact]
    if len(hits) < nth:
        raise AssertionError(f"line {exact!r} occurs {len(hits)} times, wanted {nth}")
    return hits[nth - 1]


def status_line(status="VOID", suffix=""):
    return f"> ## STATUS — **{status} as of 2026-01-01**{suffix}"


def bind_line(sha):
    return f"**Binds to:** `{sha}` (fixture bind)"


NO_BIND_LINE = "The certification is bound to no commit (voided)."


def dup_status_doc(status="VOID", binds=None, second="VOID"):
    """head_doc with a second strict STATUS line appended after the table (DUPLICATE)."""
    return head_doc(status, binds) + "\n" + status_line(second) + "\n"


def git_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["HOME"] = str(SCRATCH_ROOT)
    env["GIT_AUTHOR_DATE"] = FIXED_GIT_DATE
    env["GIT_COMMITTER_DATE"] = FIXED_GIT_DATE
    return env


class Scene:
    """A private repository: `genesis` (sources, one FED id), then `base` (the cert doc
    with the given STATUS and bind and no ledger)."""

    def __init__(self, root, status="VOID", bind_genesis=False, base_doc=None):
        self.repo = Path(tempfile.mkdtemp(prefix="repo.", dir=str(root)))
        self.g("init", "-q", "-b", "main")
        self.g("config", "user.name", "Cert Amendment Test")
        self.g("config", "user.email", "amendment-test@localhost")
        self.g("config", "commit.gpgsign", "false")
        self.genesis = self.commit({
            MOD_RS: "fn federation_mod() {}\n", PEER_RS: "fn peer() {}\n",
            RECV_RS: "fn receive() {}\n", SIGN_RS: "fn signing_check() {}\n",
            CONFIG_RS: f'pub const X: &str = "{LIVE_ID}";\n', UNRELATED_RS: "fn other() {}\n",
        }, "genesis")
        self.status = status
        self.binds = self.genesis if bind_genesis else None
        self.doc = head_doc(status, self.binds)
        if base_doc is not None:
            self.doc = base_doc(self) if callable(base_doc) else base_doc
        self.base = self.commit({CERT_REL: self.doc}, "base: certification banner")

    def g(self, *args, date=None):
        env = git_env()
        if date is not None:
            env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = date
        proc = subprocess.run(["git", "-C", str(self.repo), *args], capture_output=True,
                              env=env, timeout=GIT_TIMEOUT_S, check=False)
        if proc.returncode != 0:
            raise AssertionError(f"git {args} failed: {proc.stderr.decode('utf-8', 'replace')}")
        return proc.stdout.decode("utf-8", "replace").strip()

    def write(self, rel, content):
        path = self.repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))

    def commit(self, files, msg, date=None):
        for rel, content in files.items():
            self.write(rel, content)
        self.g("add", "--", *files)
        self.g("commit", "-q", "-m", msg, date=date)
        return self.g("rev-parse", "HEAD")

    def touch_wire(self, rel=MOD_RS, note="wire change"):
        return {rel: (self.repo / rel).read_text(encoding="utf-8") + f"// {note}\n"}

    def judge(self, head, base=None):
        return cert.check_change(self.repo, base or self.base, head)


class LedgerCase(unittest.TestCase):
    def setUp(self):
        SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
        self.tmp = Path(tempfile.mkdtemp(prefix=SCRATCH_PREFIX, dir=str(SCRATCH_ROOT)))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)
        # F6: the gate's clock is pinned. Tolerant of a gate without utc_today (the base),
        # so a red row fails on its assertion, not on an AttributeError in setUp.
        if hasattr(cert, "utc_today"):
            clock = cert.utc_today
            self.addCleanup(setattr, cert, "utc_today", clock)
        else:
            self.addCleanup(lambda: hasattr(cert, "utc_today") and delattr(cert, "utc_today"))
        cert.utc_today = lambda: RUNNER_TODAY

    def use_real_clock(self, today=None):
        """W-4 (#9321): the ONE mechanism for a cell that judges the real repository range or
        a record dated from the real calendar. The gate's real clock is read once here and held
        for the cell, so a midnight rollover between the read and the judgement cannot change
        the date the cell computed from. Returns that UTC date. Never loosens the gate: the
        ceiling is still today plus LEDGER_DATE_SKEW_DAYS. A pinned clock stays for synthetic
        cells, whose dates derive from RUNNER_TODAY. A cell that computes dates from the
        calendar reads REAL_UTC_TODAY() once itself and passes that TODAY, so the pin and the
        dates share one read and the cell still fails if this helper is re-pinned."""
        if today is None:
            today = REAL_UTC_TODAY()
        cert.utc_today = lambda: today
        return today

    def scene(self, status="VOID", bind_genesis=False, base_doc=None):
        return Scene(self.tmp, status, bind_genesis, base_doc)

    def wire_and_doc(self, s, doc, *wire):
        files = {}
        for rel in wire or (MOD_RS,):
            files.update(s.touch_wire(rel))
        files[CERT_REL] = doc
        return s.commit(files, "change under test")

    def assert_banner_refused(self, ok, out, reason, line, side, text, parsed):
        """I1: the exact first line, the #3556 text for the side, then the malformed line."""
        self.assertFalse(ok, out)
        lines = out.split("\n")
        self.assertEqual(lines[0], banner_line(reason, line, side), out)
        where = "HEAD" if side == "head" else "the range start"
        self.assertIn(f"{CERT_REL} at {where} {text}", out)
        self.assertIn(f"The cert doc at {where} " + MALFORMED_3556.format(parsed=parsed), out)
        self.assertNotIn("a new amendment record names every change", out)

    def assert_pass(self, ok, out, *needles):
        self.assertTrue(ok, out)
        for needle in needles:
            self.assertIn(needle, out)

    def assert_refused(self, ok, out, exact_line):
        self.assertFalse(ok, out)
        self.assertIn(exact_line, out.split("\n"), out)

    def assert_live_detector(self, line, reason):
        """#9303: LINE refused by the head detector with REASON where it runs: LIVE -> VOID."""
        s = self.scene("LIVE", bind_genesis=True)
        doc = head_doc("VOID") + "\n" + line + "\n"
        ok, out = s.judge(self.wire_and_doc(s, doc))
        self.assertFalse(ok, out)
        self.assertEqual(out.split("\n")[0], banner_line(reason, line_no(doc, line)), out)

    def assert_region_refused(self, ok, out, line):
        """D-1: refused, first line names the frozen region and the first differing line."""
        self.assertFalse(ok, out)
        self.assertEqual(out.split("\n")[0], REGION_FROZEN_LINE.format(line=line), out)
        self.assertNotIn("a new amendment record names every change", out)


class HonestAmendment(LedgerCase):
    def test_void_to_void_honest_amendment_passes(self):
        s = self.scene("VOID")
        files = s.touch_wire()
        files[CERT_REL] = with_ledger(s.doc, record(DAY, path_item(MOD_RS)))
        head = s.commit(files, "wire change + amendment")
        ok, out = s.judge(head)
        self.assert_pass(ok, out, "a new amendment record names every change",
                         "the certification stays VOID")
        self.assertEqual(cert.cert_banner(s.repo, head), ("VOID", "-"))

    def test_expired_to_expired_honest_amendment_passes(self):
        s = self.scene("EXPIRED", bind_genesis=True)
        files = s.touch_wire(RECV_RS)
        files[CERT_REL] = with_ledger(s.doc, record(DAY, path_item(RECV_RS)))
        head = s.commit(files, "wire change + amendment")
        ok, out = s.judge(head)
        self.assert_pass(ok, out, "the certification stays EXPIRED")
        self.assertEqual(cert.cert_banner(s.repo, head), ("EXPIRED", s.genesis))

    def test_identifier_add_and_rename_named_passes(self):
        s = self.scene("VOID")
        files = {CONFIG_RS: f'pub const X: &str = "{NEW_ID}";\n'}
        files[CERT_REL] = with_ledger(s.doc, record(DAY, id_item(NEW_ID), id_item(LIVE_ID)))
        ok, out = s.judge(s.commit(files, "rename an id + amendment"))
        self.assert_pass(ok, out, "a new amendment record names every change")

    def test_second_amendment_appends(self):
        s = self.scene("VOID")
        files = s.touch_wire()
        files[CERT_REL] = with_ledger(s.doc, record(DAY, path_item(MOD_RS)))
        first = s.commit(files, "first amendment")
        files = s.touch_wire(PEER_RS)
        files[CERT_REL] = with_ledger(s.doc, record(DAY, path_item(MOD_RS)),
                                      record(LATER_DAY, path_item(PEER_RS)))
        ok, out = s.judge(s.commit(files, "second amendment"), base=first)
        self.assert_pass(ok, out, "a new amendment record names every change")

    def test_two_new_records_may_name_the_same_path(self):
        # #6422: a promotion carries two honest records; the union is what must match.
        s = self.scene("VOID")
        files = s.touch_wire()
        files[CERT_REL] = with_ledger(s.doc, record(DAY, path_item(MOD_RS)),
                                      record(DAY, path_item(MOD_RS), path_item(PEER_RS)))
        files.update(s.touch_wire(PEER_RS))
        ok, out = s.judge(s.commit(files, "two records"))
        self.assert_pass(ok, out, "a new amendment record names every change")

    def test_drop_bind_while_expired_is_refused(self):
        # I3 (#6124 round 1): while both ends are EXPIRED/VOID the bind never changes, a
        # drop to "-" included; the drop is no longer a voiding record.
        s = self.scene("EXPIRED", bind_genesis=True)
        files = s.touch_wire()
        files[CERT_REL] = head_doc("EXPIRED", None)
        ok, out = s.judge(s.commit(files, "drop the bind"))
        # #9303: the bind line is in the frozen region, so the region reason names it.
        self.assert_region_refused(ok, out, BIND_LINE_NO)

    def test_live_reissue_unchanged(self):
        s = self.scene("LIVE", bind_genesis=True)
        wire = s.commit(s.touch_wire(), "wire change")
        head = s.commit({CERT_REL: head_doc("LIVE", wire)}, "re-issue at the wire change")
        ok, out = s.judge(head)
        self.assert_pass(ok, out, "cert doc re-issued/voided", f"banner LIVE bound to {wire}")

    def test_committed_cert_doc_carries_a_valid_ledger(self):
        blob = (HARNESS_ROOT / CERT_REL).read_bytes()
        self.assertTrue(cert.ledger_present(blob))
        # #6124 r2 (D-1, D-4): the region above the marker is the release doc, held byte-frozen
        # by the gate, so the parser reads it as a frozen region; the ledger holds ONE record.
        assert_tracked_ledger_shape(self, blob)


class RefusedAmendment(LedgerCase):
    def test_void_without_amendment_still_fails(self):
        s = self.scene("VOID")
        ok, out = s.judge(self.wire_and_doc(s, s.doc + "An incidental prose edit.\n"))
        self.assert_region_refused(ok, out, line_after(s.doc))

    def test_missing_name_fails(self):
        s = self.scene("VOID")
        head = self.wire_and_doc(s, with_ledger(s.doc, record(DAY, path_item(MOD_RS))),
                                 MOD_RS, RECV_RS)
        ok, out = s.judge(head)
        self.assert_refused(ok, out, reason_line(f"the new amendment records do not name changed {RECV_RS}"))

    def test_missing_identifier_fails(self):
        s = self.scene("VOID")
        files = {CONFIG_RS: f'pub const X: &str = "{LIVE_ID}";\npub const Y: &str = "{NEW_ID}";\n'}
        files[CERT_REL] = with_ledger(s.doc, record(DAY, path_item(MOD_RS)))
        files.update(s.touch_wire())
        ok, out = s.judge(s.commit(files, "id add, unnamed"))
        self.assert_refused(ok, out, reason_line(f"the new amendment records do not name changed {NEW_ID}"))

    def test_extra_name_fails(self):
        s = self.scene("VOID")
        doc = with_ledger(s.doc, record(DAY, path_item(MOD_RS), path_item(RECV_RS)))
        ok, out = s.judge(self.wire_and_doc(s, doc))
        self.assert_refused(ok, out, reason_line(
            f"a new amendment record names {RECV_RS}, which this change did not touch"))

    def test_doc_only_new_record_fails(self):
        s = self.scene("VOID")
        head = s.commit({CERT_REL: with_ledger(s.doc, record(DAY, path_item(MOD_RS)))}, "doc only")
        ok, out = s.judge(head)
        self.assert_refused(ok, out, reason_line(
            f"a new amendment record names {MOD_RS}, which this change did not touch"))

    def first_record(self, s):
        files = s.touch_wire()
        files[CERT_REL] = with_ledger(s.doc, record(DAY, path_item(MOD_RS)))
        return s.commit(files, "first amendment")

    def test_edited_earlier_record_fails(self):
        s = self.scene("VOID")
        first = self.first_record(s)
        doc = with_ledger(s.doc, record(LATER_DAY, path_item(MOD_RS)),
                          record(LATER_DAY, path_item(PEER_RS)))
        ok, out = s.judge(self.wire_and_doc(s, doc, PEER_RS), base=first)
        self.assert_refused(ok, out, reason_line(
            f"record 1 of the base ledger (### Amendment {DAY}) is edited, reordered or removed",
            line_no(with_ledger(s.doc, record(DAY, path_item(MOD_RS))), f"### Amendment {DAY}")))

    def test_removed_earlier_record_fails(self):
        s = self.scene("VOID")
        first = self.first_record(s)
        doc = with_ledger(s.doc, record(LATER_DAY, path_item(PEER_RS)))
        ok, out = s.judge(self.wire_and_doc(s, doc, PEER_RS), base=first)
        self.assert_refused(ok, out, reason_line(
            f"record 1 of the base ledger (### Amendment {DAY}) is edited, reordered or removed",
            line_no(with_ledger(s.doc, record(DAY, path_item(MOD_RS))), f"### Amendment {DAY}")))

    def test_record_inserted_before_earlier_record_fails(self):
        s = self.scene("VOID")
        first = self.first_record(s)
        doc = with_ledger(s.doc, record(DAY, path_item(PEER_RS)), record(DAY, path_item(MOD_RS)))
        ok, out = s.judge(self.wire_and_doc(s, doc, PEER_RS), base=first)
        self.assert_refused(ok, out, reason_line(
            f"record 1 of the base ledger (### Amendment {DAY}) is edited, reordered or removed",
            line_no(with_ledger(s.doc, record(DAY, path_item(MOD_RS))), f"### Amendment {DAY}")))

    def test_ledger_removed_at_head_fails(self):
        s = self.scene("VOID")
        first = self.first_record(s)
        ok, out = s.judge(self.wire_and_doc(s, s.doc + "Ledger dropped.\n", PEER_RS), base=first)
        # #9303: a head with no marker holds its whole doc in the region (D-1), which differs
        # from the range start's region at the first line after it.
        self.assert_region_refused(ok, out, line_after(s.doc))

    def test_doc_only_edit_of_earlier_record_fails(self):
        # #6423 / #6726: append-only holds on the doc-only path too.
        s = self.scene("VOID")
        first = self.first_record(s)
        head = s.commit({CERT_REL: with_ledger(s.doc, record(LATER_DAY, path_item(MOD_RS)))}, "edit")
        ok, out = s.judge(head, base=first)
        self.assert_refused(ok, out, reason_line(
            f"record 1 of the base ledger (### Amendment {DAY}) is edited, reordered or removed",
            line_no(with_ledger(s.doc, record(DAY, path_item(MOD_RS))), f"### Amendment {DAY}")))

    def test_future_dated_record_fails(self):
        # L-1: the ceiling is the runner's UTC date, never the author-set commit date.
        s = self.scene("VOID")
        doc = with_ledger(s.doc, record(FUTURE_DAY, path_item(MOD_RS)))
        ok, out = s.judge(self.wire_and_doc(s, doc))
        self.assert_refused(ok, out, reason_line(
            f"record dated {FUTURE_DAY} is after the runner's UTC date {RUNNER_TODAY.isoformat()} "
            "plus 1 day", line_no(doc, f"### Amendment {FUTURE_DAY}")))

    def test_future_dated_record_with_future_commit_date_fails(self):
        # L-1: a 2099 record under a 2099 commit date is still refused by the runner clock.
        s = self.scene("VOID")
        doc = with_ledger(s.doc, record(FUTURE_DAY, path_item(MOD_RS)))
        files = s.touch_wire()
        files[CERT_REL] = doc
        head = s.commit(files, "future-dated commit", date=f"{FUTURE_DAY}T12:00:00+00:00")
        ok, out = s.judge(head)
        self.assert_refused(ok, out, reason_line(
            f"record dated {FUTURE_DAY} is after the runner's UTC date {RUNNER_TODAY.isoformat()} "
            "plus 1 day", line_no(doc, f"### Amendment {FUTURE_DAY}")))

    def test_record_dated_before_the_previous_record_fails(self):
        # L-1: record dates never decrease.
        s = self.scene("VOID")
        doc = with_ledger(s.doc, record(LATER_DAY, path_item(MOD_RS)), record(DAY, path_item(MOD_RS)))
        ok, out = s.judge(self.wire_and_doc(s, doc))
        self.assert_refused(ok, out, reason_line(
            f"record dated {DAY} is before the previous record dated {LATER_DAY}; record dates "
            "must not decrease", line_no(doc, f"### Amendment {DAY}")))

    def test_same_day_records_pass(self):
        s = self.scene("VOID")
        doc = with_ledger(s.doc, record(DAY, path_item(MOD_RS)), record(DAY, path_item(PEER_RS)))
        ok, out = s.judge(self.wire_and_doc(s, doc, MOD_RS, PEER_RS))
        self.assert_pass(ok, out, "a new amendment record names every change",
                         "the certification stays VOID")

    def test_before_floor_record_fails(self):
        s = self.scene("VOID")
        doc = with_ledger(s.doc, record(BEFORE_FLOOR_DAY, path_item(MOD_RS)))
        ok, out = s.judge(self.wire_and_doc(s, doc))
        self.assert_refused(ok, out, reason_line(
            f"date {BEFORE_FLOOR_DAY} is before the ledger floor {DAY}",
            line_no(doc, f"### Amendment {BEFORE_FLOOR_DAY}")))

    def test_rebind_set_while_void_refused(self):
        s = self.scene("VOID")
        doc = with_ledger(head_doc("VOID", s.genesis), record(DAY, path_item(MOD_RS)))
        ok, out = s.judge(self.wire_and_doc(s, doc))
        self.assert_region_refused(ok, out, BIND_LINE_NO)

    def test_rebind_change_while_expired_refused(self):
        s = self.scene("EXPIRED", bind_genesis=True)
        wire = s.commit(s.touch_wire(), "wire change")
        head = s.commit({CERT_REL: head_doc("EXPIRED", wire)}, "rebind while EXPIRED")
        ok, out = s.judge(head)
        self.assert_region_refused(ok, out, BIND_LINE_NO)

    def test_doc_only_rebind_while_void_refused(self):
        s = self.scene("VOID")
        ok, out = s.judge(s.commit({CERT_REL: head_doc("VOID", s.genesis)}, "doc-only rebind"))
        self.assert_region_refused(ok, out, BIND_LINE_NO)

    def test_revoiding_status_prose_with_exact_record_is_refused(self):
        # The #9176 shape under the v9274-status vote (B-1, B-4): the STATUS prose is
        # rewritten with the word kept; the line is frozen while not LIVE, so even an exact
        # amendment record is refused and the reason belongs in the record.
        s = self.scene("VOID")
        doc = with_ledger(head_doc("VOID", None, " (amended)"), record(DAY, path_item(MOD_RS)))
        ok, out = s.judge(self.wire_and_doc(s, doc))
        # #9303: the STATUS line is in the frozen region; the region reason names it.
        self.assert_region_refused(ok, out, STATUS_LINE_NO)

    def test_revoiding_status_prose_without_record_fails(self):
        s = self.scene("VOID")
        ok, out = s.judge(self.wire_and_doc(s, head_doc("VOID", None, " (amended)")))
        # #9303: the STATUS line is in the frozen region; the region reason names it.
        self.assert_region_refused(ok, out, STATUS_LINE_NO)

    def test_status_change_with_inexact_record_fails(self):
        s = self.scene("LIVE", bind_genesis=True)
        doc = with_ledger(head_doc("VOID", None), record(DAY, path_item(PEER_RS)))
        ok, out = s.judge(self.wire_and_doc(s, doc))
        self.assertFalse(ok, out)
        self.assertIn(reason_line(f"the new amendment records do not name changed {MOD_RS}"),
                      out.split("\n"))

    def test_malformed_base_ledger_refused(self):
        s = self.scene("VOID")
        bad = with_ledger(s.doc, "\n### Amendment 2026-11-13\n- path: src/federation/mod.rs\n")
        broken = s.commit({CERT_REL: bad}, "malformed ledger lands on the base")
        files = s.touch_wire()
        files[CERT_REL] = bad + "\n### Amendment 2026-11-13\n\n- path: src/federation/mod.rs\n"
        ok, out = s.judge(s.commit(files, "append"), base=broken)
        self.assert_refused(ok, out, reason_line("expected a blank line",
                                                 line_no(bad, "- path: src/federation/mod.rs"),
                                                 side="base"))

    def test_unreadable_cert_blob_refused(self):
        s = self.scene("VOID")
        doc = with_ledger(s.doc, record(DAY, path_item(MOD_RS)))
        head = self.wire_and_doc(s, doc)
        blob = s.g("rev-parse", f"{head}:{CERT_REL}")
        (s.repo / ".git" / "objects" / blob[:2] / blob[2:]).unlink()
        ok, out = s.judge(head)
        self.assertFalse(ok, out)
        self.assertIn("(fail-closed)", out)

    def test_unreadable_cert_tree_refused(self):
        # The doc's directory object is unreadable while the diff never needs it (same
        # tree at both ends): the banner read must refuse, never read the doc as absent.
        s = self.scene("VOID")
        head = s.commit({"README.md": "unrelated\n"}, "unrelated change")
        tree = s.g("rev-parse", f"{head}:docs/compliance")
        (s.repo / ".git" / "objects" / tree[:2] / tree[2:]).unlink()
        ok, out = s.judge(head)
        self.assertFalse(ok, out)
        self.assertIn(f"{GATE_PREFIX}: ERROR — git ls-tree", out)
        self.assertIn("(fail-closed)", out)

    def test_live_with_exact_record_still_expires(self):
        # LIVE behaviour is unchanged: an exact amendment never passes a LIVE banner.
        s = self.scene("LIVE", bind_genesis=True)
        ok, out = s.judge(self.wire_and_doc(s, with_ledger(s.doc, record(DAY, path_item(MOD_RS)))))
        self.assertFalse(ok, out)
        self.assertIn(cert.EXPIRY_SENTENCE, out)
        self.assertNotIn("a new amendment record names every change", out)

    def test_duplicate_binds_with_exact_record_refused(self):
        # A malformed banner (two Binds-to lines) is never an amendment pass.
        s = self.scene("VOID")
        bind = bind_line(s.genesis)
        assert NO_BIND_LINE in s.doc
        doc = with_ledger(s.doc.replace(NO_BIND_LINE, f"{bind}\n\n{bind}"),
                          record(DAY, path_item(MOD_RS)))
        ok, out = s.judge(self.wire_and_doc(s, doc))
        # #9303: the region differs at the bind line first, so the region is the reason.
        self.assert_region_refused(ok, out, region_first_diff(s.doc, doc))
        self.assertEqual(region_first_diff(s.doc, doc), BIND_LINE_NO)


def hostile_rows():
    """(name, head doc text or bytes, exact reason, line or None). Every head adds an
    otherwise honest record for the MOD_RS wire change."""
    base = head_doc("VOID")
    honest = record(DAY, path_item(MOD_RS))
    rows = []

    def pre(name, block, reason, needle):
        doc = with_ledger(base, honest, pre=block)
        rows.append((name, doc, reason, line_no(doc, needle) if needle else None))

    pre("fence_open", "```text\nhidden\n\n", "a fence opened here is still open at the ledger marker", "```text")
    pre("tilde_fence_open", "~~~~\nhidden\n\n", "a fence opened here is still open at the ledger marker", "~~~~")
    pre("longer_closer_needed", "````\n```\n\n", "a fence opened here is still open at the ledger marker", "````")
    pre("other_char_closer", "```txt\n~~~\n\n", "a fence opened here is still open at the ledger marker", "```txt")
    pre("closer_with_info", "~~~~~\n~~~~~ x\n\n", "a fence opened here is still open at the ledger marker", "~~~~~")
    pre("list_item_fence", "- ```\n  hidden\n\n", "a fence-like line inside a container or indented is not supported", "- ```")
    pre("indented_fence", "   ```\n\n", "a fence-like line inside a container or indented is not supported", "   ```")
    pre("indented_code_fence", "    ```\n\n", "a fence-like line inside a container or indented is not supported", "    ```")
    pre("quoted_fence", "> ```\n\n", "a fence-like line inside a container or indented is not supported", "> ```")
    pre("nested_quote_list_fence", "> - > ~~~\n\n", "a fence-like line inside a container or indented is not supported", "> - > ~~~")
    pre("backtick_info_string", "```a`b\n\n", "a fence opener with a backtick in its info string is not supported", "```a`b")
    pre("html_comment_open", "<!-- open\n\n", "an HTML block start is not supported (only a one-line <!-- ... --> comment)", "<!-- open")
    pre("html_details", "<details>\n\n", "an HTML block start is not supported (only a one-line <!-- ... --> comment)", "<details>")
    pre("html_pre", "<pre>\n\n", "an HTML block start is not supported (only a one-line <!-- ... --> comment)", "<pre>")
    pre("html_processing", "<?php\n\n", "an HTML block start is not supported (only a one-line <!-- ... --> comment)", "<?php")
    pre("html_declaration", "<!DOCTYPE x\n\n", "an HTML block start is not supported (only a one-line <!-- ... --> comment)", "<!DOCTYPE x")
    pre("html_cdata", "<![CDATA[\n\n", "an HTML block start is not supported (only a one-line <!-- ... --> comment)", "<![CDATA[")
    pre("html_close_tag", "</div>\n\n", "an HTML block start is not supported (only a one-line <!-- ... --> comment)", "</div>")
    pre("html_in_list_item", "- <details>\n\n", "an HTML block start is not supported (only a one-line <!-- ... --> comment)", "- <details>")
    pre("html_in_quote", "> <script>\n\n", "an HTML block start is not supported (only a one-line <!-- ... --> comment)", "> <script>")
    pre("lookalike_marker_case", "## amendment ledger (rule b, append-only)\n\n", "a heading-like line naming an amendment outside the ledger", "## amendment ledger (rule b, append-only)")
    pre("lookalike_record", "### Amendment 2026-11-13\n\n", "a heading-like line naming an amendment outside the ledger", "### Amendment 2026-11-13")
    pre("lookalike_nbsp_record", "### Amendment 2026-11-13\n\n", "a heading-like line naming an amendment outside the ledger", "### Amendment 2026-11-13")
    pre("lookalike_quoted_record", "> ### Amendment 2026-11-13\n\n", "a heading-like line naming an amendment outside the ledger", "> ### Amendment 2026-11-13")
    pre("lookalike_indented_record", "    ### Amendment 2026-11-13\n\n", "a heading-like line naming an amendment outside the ledger", "    ### Amendment 2026-11-13")

    def char(name, ch, cat):
        doc = with_ledger(base, honest, pre=f"prose {ch} here\n\n")
        rows.append((name, doc, f"forbidden character U+{ord(ch):04X} ({cat})", line_no(doc, f"prose {ch} here")))

    char("bare_cr", "\r", "Cc")
    char("nul", "\x00", "Cc")
    char("form_feed", "\x0c", "Cc")
    char("tab", "\t", "Cc")
    char("next_line", "\x85", "Cc")
    char("line_separator", " ", "Zl")
    char("paragraph_separator", " ", "Zp")
    char("zero_width_space", "​", "Cf")
    char("bidi_override", "‮", "Cf")
    char("bom", "﻿", "Cf")
    char("private_use", "", "Co")
    char("unassigned", "͸", "Cn")

    def region(name, ledger, reason, needle, offset=0):
        doc = with_ledger(base, ledger)
        if needle is None:
            # The last line of the document (a trailing blank), counted from the end.
            where = len(doc.split("\n")) - 1
        else:
            where = line_no(doc, needle) + offset
        rows.append((name, doc, reason, where))

    region("setext_under_heading", f"\n### Amendment {DAY}\n===\n", "expected a blank line", "===")
    region("link_reference_definition", f"\n### Amendment {DAY}\n\n[x]: https://example.invalid\n",
           "expected an item line '- id: AI_MEMORY_FED_*' or '- path: <watched path>'", "[x]: https://example.invalid")
    region("html_comment_in_region", "\n<!-- x -->\n", "expected '### Amendment YYYY-MM-DD'", "<!-- x -->")
    region("nbsp_in_region", f"\n### Amendment {DAY}\n\n- path: {MOD_RS}\n",
           "character outside printable ASCII in the ledger", f"- path: {MOD_RS}")
    region("quoted_record", f"\n> ### Amendment {DAY}\n", "expected '### Amendment YYYY-MM-DD'", f"> ### Amendment {DAY}")
    region("heading_trailing_text", f"\n### Amendment {DAY} closing #\n\n- path: {MOD_RS}\n",
           "expected '### Amendment YYYY-MM-DD'", f"### Amendment {DAY} closing #")
    region("no_blank_after_marker",f"### Amendment {DAY}\n\n- path: {MOD_RS}\n", "expected a blank line", f"### Amendment {DAY}")
    region("no_blank_after_heading", f"\n### Amendment {DAY}\n- path: {MOD_RS}\n", "expected a blank line", f"- path: {MOD_RS}")
    region("bad_calendar_date", f"\n### Amendment 2026-02-30\n\n- path: {MOD_RS}\n", "date 2026-02-30 is not a calendar date", "### Amendment 2026-02-30")
    region("unsorted_items", f"\n### Amendment {DAY}\n\n- path: {PEER_RS}\n- path: {MOD_RS}\n",
           f"item lines must be sorted and unique ({ITEM_ORDER}; this line is not after the previous one)", f"- path: {MOD_RS}")
    region("duplicate_items", f"\n### Amendment {DAY}\n\n- path: {MOD_RS}\n- path: {MOD_RS}\n",
           f"item lines must be sorted and unique ({ITEM_ORDER}; this line is not after the previous one)",
           f"- path: {MOD_RS}", offset=1)
    region("unwatched_path", f"\n### Amendment {DAY}\n\n- path: {UNRELATED_RS}\n",
           f"path {UNRELATED_RS} is not a section 7 watched path", f"- path: {UNRELATED_RS}")
    region("lowercase_id", f"\n### Amendment {DAY}\n\n- id: ai_memory_fed_x\n",
           "expected an item line '- id: AI_MEMORY_FED_*' or '- path: <watched path>'", "- id: ai_memory_fed_x")
    region("trailing_space", f"\n### Amendment {DAY}\n\n- path: {MOD_RS} \n",
           "expected an item line '- id: AI_MEMORY_FED_*' or '- path: <watched path>'", f"- path: {MOD_RS} ")
    region("trailing_blank_line", f"\n### Amendment {DAY}\n\n- path: {MOD_RS}\n\n",
           "trailing blank line at the end of the ledger", None)
    region("heading_without_items", f"\n### Amendment {DAY}\n\n", "the record is incomplete at the end of the file",
           f"### Amendment {DAY}")
    region("long_line", f"\n### Amendment {DAY}\n\n- path: src/federation/{'a' * LINE_LIMIT_BYTES}.rs\n",
           f"line longer than {LINE_LIMIT_BYTES} bytes", f"- path: src/federation/{'a' * LINE_LIMIT_BYTES}.rs")

    twice = with_ledger(base, honest) + "\n" + MARKER + "\n"
    rows.append(("marker_twice", twice, "the ledger marker line appears 2 times, expected exactly once", None))
    inside = base + "```\n\n" + MARKER + "\n\n```\n"
    rows.append(("marker_inside_fence", inside, "a fence opened here is still open at the ledger marker",
                 line_no_last(inside, "```", MARKER)))
    glued = base.rstrip("\n") + "\n" + MARKER + "\n" + honest
    rows.append(("marker_without_blank_above", glued, "the ledger marker must follow a blank line", line_no(glued, MARKER)))
    lookalike = with_ledger(base, honest).replace(MARKER, MARKER.replace("append-only", "append only"))
    rows.append(("marker_lookalike_over_records", lookalike,
                 "the ledger marker line appears 0 times, expected exactly once", None))
    front = "---\n" + with_ledger(base, honest)
    rows.append(("yaml_front_matter", front, "front matter on line 1 is not supported", 1))
    toml = "+++\n" + with_ledger(base, honest)
    rows.append(("toml_front_matter", toml, "front matter on line 1 is not supported", 1))
    # Round 2 (D-5): "> Status prose." would join line 8's "live" across the soft line break
    # and be refused as a STATUS-like line first; the row tests the missing strict line.
    no_status = with_ledger(base.replace("> ## STATUS — **VOID as of 2026-01-01**", "> Banner prose."), honest)
    rows.append(("status_missing", no_status, "the STATUS banner must appear exactly once, above the ledger (found 0)", None))
    rows.append(("no_final_line_feed", with_ledger(base, honest).rstrip("\n"), "the document does not end with a line feed", None))
    bad_utf8 = with_ledger(base, honest).encode("utf-8").replace(b"Quoted prose", b"Quoted \xff prose")
    rows.append(("invalid_utf8", bad_utf8, f"not strict UTF-8 (invalid byte at offset {bad_utf8.index(b'\xff')})", None))
    return rows


# I1 (#6124 round 1): the banner precondition runs before the ledger parse, so a head with
# no strict STATUS line is refused by the banner reason at gate level; the parser row keeps
# its ledger reason.
GATE_FIRST_LINE = {"status_missing": banner_line(NO_STRICT_STATUS)}


class HostileTable(LedgerCase):
    def test_every_hostile_row_is_refused_with_its_exact_reason(self):
        s = self.scene("VOID")
        for name, doc, reason, line in hostile_rows():
            with self.subTest(row=name):
                files = s.touch_wire(note=name)
                files[CERT_REL] = doc
                head = s.commit(files, f"hostile row {name}")
                ok, out = s.judge(head)
                rc = 0 if ok else 1
                self.assertEqual(rc, 1, f"{name}: {out}")
                # #6124 r2 (D-1) and #9303: a row whose head region differs from the range
                # start's is refused FIRST as a frozen-region edit at its first differing line;
                # the parser test below keeps every row's own reason. A row with an identical
                # region (a ledger-only row, or two markers) keeps its gate reason.
                diff = region_first_diff(s.doc, doc)
                # A head with no strict STATUS line is not frozen: its banner reason stays.
                if diff is not None and name not in GATE_FIRST_LINE:
                    self.assertEqual(out.split("\n")[0], REGION_FROZEN_LINE.format(line=diff),
                                     f"{name}: {out}")
                    if reason.startswith("forbidden character"):
                        self.assertEqual(diff, line, name)
                    continue
                expected = GATE_FIRST_LINE.get(name, reason_line(reason, line))
                self.assertIn(expected, out.split("\n"), f"{name}: {out}")

    def test_parser_refuses_each_row_without_raising_anything_else(self):
        for name, doc, reason, line in hostile_rows():
            with self.subTest(row=name):
                self.assertEqual(ledger_error(doc), (reason, line))


class Generative(LedgerCase):
    def build(self, rng, records):
        # Record dates never decrease (#6124 L-1): draw the offsets, then sort them.
        out = []
        for offset in sorted(rng.randrange(30) for _ in range(records)):
            date = datetime.date(2026, 11, 13) + datetime.timedelta(days=offset)
            items = sorted(rng.sample(NAME_POOL, rng.randrange(1, len(NAME_POOL) + 1)))
            out.append(record(date.isoformat(), *items))
        return out

    def test_valid_ledgers_round_trip(self):
        rng = random.Random(GENERATIVE_SEED)
        for _ in range(GENERATIVE_ROUNDS):
            recs = self.build(rng, rng.randrange(0, 6))
            parsed = cert.parse_ledger(with_ledger(head_doc(), *recs).encode("utf-8"), "head")
            self.assertEqual(["".join(f"{ln}\n" for ln in r.lines) for r in parsed],
                             [r.replace("\n\n", "\n", 1).lstrip("\n") for r in recs])

    def test_injected_invalid_line_is_refused_at_its_line(self):
        rng = random.Random(GENERATIVE_SEED + 1)
        for _ in range(GENERATIVE_ROUNDS):
            doc = with_ledger(head_doc(), *self.build(rng, rng.randrange(1, 5)))
            lines = doc.split("\n")[:-1]
            marker_at = lines.index(MARKER)
            pos = rng.randrange(marker_at + 1, len(lines) + 1)
            bad = rng.choice(ALWAYS_BAD_LINES)
            lines.insert(pos, bad)
            got = ledger_error("\n".join(lines) + "\n")
            self.assertIsNotNone(got, bad)
            self.assertEqual(got[1], pos + 1, f"{bad!r} at line {pos + 1}: {got}")


class Bounds(LedgerCase):
    def timed(self, blob):
        start = time.monotonic()
        try:
            result = cert.parse_ledger(blob, "head")
        except cert.LedgerError as exc:
            result = (exc.reason, exc.line)
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, PARSE_BOUND_S, f"parse took {elapsed:.2f}s")
        return result

    def test_100k_line_ledger_parses_in_linear_time(self):
        recs = [record(DAY, path_item(MOD_RS))] * (BIG_LEDGER_LINES // 4)
        blob = with_ledger(head_doc(), *recs).encode("utf-8")
        self.assertEqual(len(self.timed(blob)), BIG_LEDGER_LINES // 4)

    def test_10mb_single_line_is_refused_quickly(self):
        doc = with_ledger(head_doc(), record(DAY, "- path: src/federation/" + "a" * BIG_LINE_BYTES))
        blob = doc.encode("utf-8")
        self.assertEqual(self.timed(blob),
                         (f"the document is {len(blob)} bytes, over the {DOC_LIMIT_BYTES}-byte limit", None))

    def test_1mb_line_under_the_cap_is_refused_quickly(self):
        doc = with_ledger(head_doc(), record(DAY, "- path: src/federation/" + "a" * LONG_LINE_BYTES))
        lines = doc.split("\n")
        self.assertEqual(self.timed(doc.encode("utf-8")),
                         (f"line longer than {LINE_LIMIT_BYTES} bytes", len(lines) - 1))

    def test_10mb_prose_line_before_the_marker_is_refused_quickly(self):
        doc = with_ledger(head_doc(), pre="x" * BIG_LINE_BYTES + "\n\n")
        blob = doc.encode("utf-8")
        self.assertEqual(self.timed(blob),
                         (f"the document is {len(blob)} bytes, over the {DOC_LIMIT_BYTES}-byte limit", None))

    def test_1mb_prose_line_before_the_marker_is_refused_at_its_line(self):
        # The per-line cap runs before any pre-region regex (M-2).
        prose = "x" * LONG_LINE_BYTES
        doc = with_ledger(head_doc(), pre=prose + "\n\n")
        self.assertEqual(self.timed(doc.encode("utf-8")),
                         (f"line longer than {PRE_LINE_LIMIT_BYTES} bytes above the ledger",
                          line_no(doc, prose)))


    def test_pre_region_lines_parse_in_linear_time(self):
        # M-2: 10K, 100K and 1M plain pre-region lines; the bound grows linearly with N.
        honest = record(DAY, path_item(MOD_RS))
        for count in PRE_REGION_LINES:
            with self.subTest(lines=count):
                blob = with_ledger(head_doc(), honest, pre="p\n" * count + "\n").encode("utf-8")
                start = time.monotonic()
                parsed = cert.parse_ledger(blob, "head")
                elapsed = time.monotonic() - start
                bound = PARSE_BOUND_S + PRE_REGION_S_PER_LINE * count
                self.assertLess(elapsed, bound, f"{count} lines took {elapsed:.2f}s")
                self.assertEqual(len(parsed), 1)

    def test_100k_line_emphasis_paragraph_is_linear(self):
        # M-2: 100K unclosed '**' openers in one paragraph, then a line naming an amendment.
        doc = with_ledger(head_doc(), record(DAY, path_item(MOD_RS)),
                          pre="**x\n" * BIG_EMPHASIS_LINES + "**Amendment** x\n\n")
        self.assertEqual(self.timed(doc.encode("utf-8")),
                         ("emphasis naming an amendment or a status above the ledger",
                          line_no(doc, "**Amendment** x")))

    def test_100k_binds_line_is_refused_under_one_second(self):
        # M-3: a 100K-byte Binds line skips the strict regex (per-line cap first) and is
        # refused by the looser detector, end to end through the gate, within FAST_BOUND_S.
        s = self.scene("VOID")
        big = "**Binds to:** `" + "a" * BIG_BINDS_BYTES + "`"
        doc = with_ledger(s.doc + "\n" + big + "\n", record(DAY, path_item(MOD_RS)))
        head = self.wire_and_doc(s, doc)
        start = time.monotonic()
        ok, out = s.judge(head)
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, FAST_BOUND_S, f"gate took {elapsed:.2f}s")
        # #9303: frozen, so the region reason comes first; at a LIVE end the head detector
        # refuses the same 100K line by its size, under the same ceiling.
        self.assert_region_refused(ok, out, region_first_diff(s.doc, doc))
        start = time.monotonic()
        self.assert_live_detector(
            big, f"a line over {PRE_LINE_LIMIT_BYTES} bytes the head detector does not read")
        self.assertLess(time.monotonic() - start, FAST_BOUND_S)


PRE_REGION_S_PER_LINE = 25e-6


class BannerPrecondition(LedgerCase):
    """H-A / F1 (I1): one clean banner at both ends, judged before any ledger reason."""

    def test_doc_only_two_binds_while_void_refused(self):
        s = self.scene("VOID")
        bind = bind_line(s.genesis)
        doc = s.doc.replace(NO_BIND_LINE, f"{bind}\n\n{bind}")
        ok, out = s.judge(s.commit({CERT_REL: doc}, "doc-only: two binds"))
        # #9303: a doc-only range takes the same order: the region reason first.
        self.assert_region_refused(ok, out, BIND_LINE_NO)

    def test_duplicate_both_ends_with_exact_record_refused(self):
        for status, bound in (("VOID", False), ("EXPIRED", True)):
            with self.subTest(status=status):
                s = self.scene(status, bind_genesis=bound, base_doc=lambda sc, st=status: dup_status_doc(
                    st, sc.binds, st))
                doc = with_ledger(s.doc, record(DAY, path_item(MOD_RS)))
                ok, out = s.judge(self.wire_and_doc(s, doc))
                self.assert_banner_refused(
                    ok, out, STRICT_STATUS_SECOND, nth_line_no(s.doc, status_line(status), 2),
                    "base", DUPLICATE_3556, f"DUPLICATE {s.binds or '-'}")

    def test_duplicate_to_other_duplicate_refused(self):
        for wire in (True, False):
            with self.subTest(wire=wire):
                s = self.scene("VOID", base_doc=lambda sc: dup_status_doc("VOID"))
                doc = dup_status_doc("VOID", None, "EXPIRED")
                files = s.touch_wire() if wire else {}
                files[CERT_REL] = doc
                ok, out = s.judge(s.commit(files, "dup to other dup"))
                self.assert_banner_refused(
                    ok, out, STRICT_STATUS_SECOND, nth_line_no(s.doc, status_line("VOID"), 2),
                    "base", DUPLICATE_3556, "DUPLICATE -")

    def test_base_only_duplicate_refused(self):
        s = self.scene("VOID", base_doc=lambda sc: dup_status_doc("VOID"))
        doc = with_ledger(head_doc("VOID"), record(DAY, path_item(MOD_RS)))
        ok, out = s.judge(self.wire_and_doc(s, doc))
        self.assert_banner_refused(ok, out, STRICT_STATUS_SECOND,
                                   nth_line_no(s.doc, status_line("VOID"), 2), "base",
                                   DUPLICATE_3556, "DUPLICATE -")

    def test_base_only_unparseable_refused(self):
        s = self.scene("VOID", base_doc=lambda sc: head_doc("VOID").replace(
            status_line("VOID"), "> Status prose."))
        doc = with_ledger(head_doc("VOID"), record(DAY, path_item(MOD_RS)))
        ok, out = s.judge(self.wire_and_doc(s, doc))
        self.assert_banner_refused(ok, out, NO_STRICT_STATUS, None, "base", UNPARSEABLE_3556,
                                   "UNPARSEABLE -")

    def test_over_cap_head_refused_by_the_banner(self):
        # F4: the size cap applies before the split, at gate level.
        s = self.scene("VOID")
        doc = with_ledger(s.doc + ("y" * 80 + "\n") * (OVER_CAP_PAD // 81) + "\n",
                          record(DAY, path_item(MOD_RS)))
        ok, out = s.judge(self.wire_and_doc(s, doc))
        size = len(doc.encode("utf-8"))
        self.assert_banner_refused(
            ok, out, f"the document is {size} bytes, over the {DOC_LIMIT_BYTES}-byte limit", None,
            "head", UNPARSEABLE_3556, "UNPARSEABLE -")


class BaseLedgerTolerance(LedgerCase):
    """F5: the base is judged for grammar only (no watched-path check, no size cap)."""

    def test_base_record_naming_an_unwatched_path_is_accepted(self):
        s = self.scene("VOID", base_doc=lambda sc: with_ledger(
            head_doc("VOID"), record(DAY, path_item(UNRELATED_RS))))
        ok, out = s.judge(self.wire_and_doc(s, s.doc + record(DAY, path_item(MOD_RS))))
        self.assert_pass(ok, out, "a new amendment record names every change",
                         "the certification stays VOID")

    def test_base_over_the_cap_is_accepted(self):
        # Option B (v9274-detector D-1): the base's size is never itself a refusal, but a
        # head that drops the base's pre-marker bytes is refused for the frozen region (a
        # head that keeps them is over the head cap). decision: assert the region refusal
        # over keeping the round-1 PASS because D-1 refuses every pre-marker difference.
        s = self.scene("VOID", base_doc=lambda sc: with_ledger(
            head_doc("VOID") + ("y" * 80 + "\n") * (OVER_CAP_PAD // 81) + "\n"))
        doc = with_ledger(head_doc("VOID"), record(DAY, path_item(MOD_RS)))
        ok, out = s.judge(self.wire_and_doc(s, doc))
        self.assert_region_refused(ok, out, len(head_doc("VOID").split("\n")))
        self.assertNotIn("byte-limit", out)


# H-B / M-2 (I4): pre-region constructs that hide or fake a record or a banner.
PRE_LEDGER_ROWS = (
    ("atx_in_fence", "```\n### Amendment 2026-11-13\n\n- path: src/federation/peer.rs\n```\n\n",
     "a fence body naming an amendment or a status above the ledger", "### Amendment 2026-11-13"),
    ("html_inline_open", "<!-- a --> <!--\n\nhidden text\n\n-->\n\n",
     "a second '<!--' on one line above the ledger", "<!-- a --> <!--"),
    ("setext_fake_ledger", "Amendment ledger (rule B, append-only)\n---\n\nAmendment 2026-11-14\n---\n\n"
     "- path: src/federation/peer.rs\n\n",
     "a setext heading naming an amendment or a status above the ledger",
     "Amendment ledger (rule B, append-only)"),
    ("bold_fake_record", "**Amendment 2026-11-14:** path src/federation/peer.rs\n\n",
     "emphasis naming an amendment or a status above the ledger",
     "**Amendment 2026-11-14:** path src/federation/peer.rs"),
    ("link_ref", "[amendment]: https://example.invalid/#amendment\n\n",
     "a link reference definition naming an amendment or a status above the ledger",
     "[amendment]: https://example.invalid/#amendment"),
)
PRE_BANNER_ROWS = (
    ("nested_quote", "> > ## STATUS — **LIVE as of 2026-11-13** bound to everything"),
    ("h4", "#### STATUS — **LIVE as of 2026-11-13**"),
)
ALWAYS_BAD_PRE_LINES = (
    ("x" * (PRE_LINE_LIMIT_BYTES + 1), f"line longer than {PRE_LINE_LIMIT_BYTES} bytes above the ledger"),
    ("<!-- a --> <!--", "a second '<!--' on one line above the ledger"),
)


class PreRegion(LedgerCase):
    def test_hiding_constructs_are_refused_at_their_line(self):
        s = self.scene("VOID")
        for name, block, reason, needle in PRE_LEDGER_ROWS:
            with self.subTest(row=name):
                doc = with_ledger(s.doc, record(DAY, path_item(MOD_RS)), pre=block)
                ok, out = s.judge(self.wire_and_doc(s, doc))
                # #9303: the gate names the region at its first new line; the parser keeps
                # the construct's own reason and line.
                self.assert_region_refused(ok, out, region_first_diff(s.doc, doc))
                self.assertEqual(ledger_error(doc), (reason, line_no(doc, needle)), name)

    def test_banner_lookalikes_above_the_ledger_are_refused_by_the_banner(self):
        s = self.scene("VOID")
        for name, fake in PRE_BANNER_ROWS:
            with self.subTest(row=name):
                doc = with_ledger(s.doc, record(DAY, path_item(MOD_RS)), pre=fake + "\n\n")
                ok, out = s.judge(self.wire_and_doc(s, doc))
                self.assert_region_refused(ok, out, line_no(doc, fake))
                self.assert_live_detector(fake, LOOSE_STATUS)

    def test_hide_status_show_live_refused(self):
        s = self.scene("VOID")
        fake = "#### STATUS — **LIVE as of 2026-11-13**"
        doc = with_ledger(s.doc.replace(
            status_line("VOID"), f"{fake}\n\n<!-- x --> <!--\n{status_line('VOID')}\n-->"),
            record(DAY, path_item(MOD_RS)))
        ok, out = s.judge(self.wire_and_doc(s, doc))
        self.assert_region_refused(ok, out, STATUS_LINE_NO)

    def test_hide_ledger_to_eof_refused(self):
        s = self.scene("VOID")
        doc = s.doc + "<!-- x --> <!--\n\n" + MARKER + "\n" + record(DAY, path_item(MOD_RS))
        ok, out = s.judge(self.wire_and_doc(s, doc))
        self.assert_region_refused(ok, out, line_no(doc, "<!-- x --> <!--"))
        self.assertEqual(ledger_error(doc), (
            "a second '<!--' on one line above the ledger", line_no(doc, "<!-- x --> <!--")))

    def test_always_bad_pre_line_is_refused_at_every_position(self):
        base = with_ledger(head_doc("VOID"), record(DAY, path_item(MOD_RS)))
        lines = base.split("\n")
        marker_at = lines.index(MARKER)
        for bad, reason in ALWAYS_BAD_PRE_LINES:
            for pos in range(marker_at):
                with self.subTest(bad=bad[:16], line=pos + 1):
                    doc = "\n".join(lines[:pos] + [bad] + lines[pos:])
                    self.assertEqual(ledger_error(doc), (reason, pos + 1))


class Flip(LedgerCase):
    """H-C (I2): a VOID <-> EXPIRED change goes to the amendment branch."""

    def test_flip_without_record_refused(self):
        for old, new in (("VOID", "EXPIRED"), ("EXPIRED", "VOID")):
            with self.subTest(flip=f"{old}->{new}"):
                s = self.scene(old)
                ok, out = s.judge(self.wire_and_doc(s, head_doc(new)))
                self.assertFalse(ok, out)
                self.assertIn(cert.EXPIRY_SENTENCE, out)
                self.assertIn(f"The STATUS word changed {old} → {new}; a change between VOID and "
                              "EXPIRED is not a re-issue and not a voiding record (#6124).",
                              out.split("\n"))

    def test_flip_with_exact_record_passes(self):
        for old, new in (("VOID", "EXPIRED"), ("EXPIRED", "VOID")):
            with self.subTest(flip=f"{old}->{new}"):
                s = self.scene(old)
                ok, out = s.judge(self.wire_and_doc(
                    s, with_ledger(head_doc(new), record(DAY, path_item(MOD_RS)))))
                self.assert_pass(ok, out, "a new amendment record names every change",
                                 f"the certification goes {old} → {new}")

    def test_flip_with_missing_name_refused(self):
        s = self.scene("VOID")
        doc = with_ledger(head_doc("EXPIRED"), record(DAY, path_item(PEER_RS)))
        ok, out = s.judge(self.wire_and_doc(s, doc))
        self.assertFalse(ok, out)
        self.assertEqual(out.split("\n"), [
            reason_line(f"the new amendment records do not name changed {MOD_RS}")], out)


# v9274-status vote tally (3-agent vote 71472661), B-1 .. B-5.
B1_EDITS = (
    ("en_dash", lambda line: line.replace("—", "–")),
    ("lowercase_label", lambda line: line.replace("STATUS", "status")),
    ("heading_level", lambda line: line.replace("## ", "### ")),
    ("trailing_space", lambda line: line + " "),
    ("prose_kept_word", lambda line: line + " (amended)"),
)
B3_TOKENS = (
    *((probe, probe) for probe in PROBED_STATUS),
    ("synonym_reinstated", "**REINSTATED as of"),
    ("homoglyph_live", f"**LIV{HOMOGLYPH_E} as of"),
    ("homoglyph_void", f"**V{HOMOGLYPH_O}ID as of"),
    ("zero_width_split", f"**VO{ZERO_WIDTH}ID as of"),
)


class VoteTally(LedgerCase):
    def test_b1_status_line_bytes_frozen_on_amendment(self):
        # B-1 / B-4: every byte edit of the STATUS line (no normalisation) is refused with
        # the frozen reason, even with an exact record.
        for name, edit in B1_EDITS:
            with self.subTest(edit=name):
                s = self.scene("VOID")
                doc = with_ledger(s.doc.replace(status_line("VOID"), edit(status_line("VOID"))),
                                  record(DAY, path_item(MOD_RS)))
                ok, out = s.judge(self.wire_and_doc(s, doc))
                # #9303: the frozen region reason names the STATUS line it differs at.
                self.assert_region_refused(ok, out, STATUS_LINE_NO)

    def test_b2_flip_with_any_other_byte_changed_refused(self):
        s = self.scene("VOID")
        doc = with_ledger(head_doc("EXPIRED").replace("2026-01-01", DAY),
                          record(DAY, path_item(MOD_RS)))
        ok, out = s.judge(self.wire_and_doc(s, doc))
        # #9303: the STATUS line is in the frozen region; the region reason names it.
        self.assert_region_refused(ok, out, STATUS_LINE_NO)

    def test_b2_token_only_flip_with_exact_record_passes(self):
        s = self.scene("VOID")
        ok, out = s.judge(self.wire_and_doc(
            s, with_ledger(head_doc("EXPIRED"), record(DAY, path_item(MOD_RS)))))
        self.assert_pass(ok, out, "the certification goes VOID → EXPIRED")

    def test_b3_b5_malformed_tokens_refused_as_malformed(self):
        # B-3 / B-5: never read as VOID; each is a STATUS-like line the strict grammar does
        # not read, so the banner is UNPARSEABLE, even with an exact record.
        for name, token in B3_TOKENS:
            with self.subTest(token=name):
                s = self.scene("VOID")
                doc = with_ledger(s.doc.replace("**VOID as of", token),
                                  record(DAY, path_item(MOD_RS)))
                ok, out = s.judge(self.wire_and_doc(s, doc))
                self.assert_banner_refused(ok, out, LOOSE_STATUS, STATUS_LINE_NO, "head",
                                           UNPARSEABLE_3556, "UNPARSEABLE -")
                self.assertNotIn("stays VOID", out)


# #6124 round 1 mutation proof: one row per looser-detector arm, cap edge and pre-region
# reason, so a gate with any one arm or bound weakened fails on an exact-reason assertion
# and not only on a timing row. Every row carries an exact record.
NBSP = " "
LOOSE_STATUS_ARM_ROWS = (
    ("word_without_star", "#### STATUS: LIVE as of 2026-11-13"),
    ("unicode_space_separator", f"Status{NBSP}LIVE as of 2026-11-13"),
    ("format_char_in_label", f"STA{ZERO_WIDTH}TUS: LIVE as of 2026-11-13"),
)
LOOSE_BINDS_ARM_ROWS = (
    ("plural_then_colon", "Binds to: the commit named below"),
    ("singular_then_hex_run", "bind to deadbeefcafe0123 per the note"),
    ("hyphen_separator", "Bind-to: the commit named below"),
)
PRE_INLINE_ROWS = (
    ("inline_html_naming_amendment", "Prose <span>Amendment 2026-11-14</span> here.",
     "inline HTML naming an amendment or a status above the ledger"),
    ("comment_not_closed_on_its_line", "Prose <!-- open",
     "an HTML comment not closed on its line above the ledger"),
)
PAD_LINE = "y" * 80 + "\n"


def doc_of_size(doc, records, size):
    """with_ledger(DOC, *RECORDS) padded above the marker with prose to exactly SIZE bytes."""
    bare = len(with_ledger(doc, *records, pre="\n").encode("utf-8"))
    fill = size - bare
    whole, rest = divmod(fill, len(PAD_LINE))
    pad = PAD_LINE * whole + ("y" * (rest - 1) + "\n" if rest else "")
    out = with_ledger(doc, *records, pre=pad + "\n")
    if len(out.encode("utf-8")) != size:
        raise AssertionError(f"fixture is {len(out.encode('utf-8'))} bytes, wanted {size}")
    return out


class MutationKillRows(LedgerCase):
    def test_each_loose_status_arm_refuses_its_decoy(self):
        s = self.scene("VOID")
        for name, fake in LOOSE_STATUS_ARM_ROWS:
            with self.subTest(row=name):
                doc = with_ledger(s.doc, record(DAY, path_item(MOD_RS)), pre=fake + "\n\n")
                ok, out = s.judge(self.wire_and_doc(s, doc))
                # #9303: frozen, region first; each arm still refuses its decoy where the
                # head detector runs (a LIVE end).
                self.assert_region_refused(ok, out, line_no(doc, fake))
                self.assert_live_detector(fake, LOOSE_STATUS)

    def test_each_loose_binds_arm_refuses_its_decoy(self):
        # Same refusal shape as the M-3 row (Bounds): the decoy's line, then the #3556
        # Binds text, then the parsed banner.
        s = self.scene("VOID")
        for name, fake in LOOSE_BINDS_ARM_ROWS:
            with self.subTest(row=name):
                doc = with_ledger(s.doc, record(DAY, path_item(MOD_RS)), pre=fake + "\n\n")
                ok, out = s.judge(self.wire_and_doc(s, doc))
                self.assert_region_refused(ok, out, line_no(doc, fake))
                self.assert_live_detector(fake, LOOSE_BINDS)

    def test_two_binds_like_lines_still_name_the_duplicate(self):
        s = self.scene("VOID")
        fake = LOOSE_BINDS_ARM_ROWS[0][1]
        doc = with_ledger(s.doc.replace(NO_BIND_LINE, bind_line(s.genesis)),
                          record(DAY, path_item(MOD_RS)), pre=fake + "\n\n")
        ok, out = s.judge(self.wire_and_doc(s, doc))
        self.assert_region_refused(ok, out, BIND_LINE_NO)

    def test_size_cap_edge_is_exact(self):
        rec = record(DAY, path_item(MOD_RS))
        at_cap = doc_of_size(head_doc(), (rec,), DOC_LIMIT_BYTES)
        # Option B (D-1): the base holds the head's pre-marker region, so only the size is
        # under test.
        s = self.scene("VOID", base_doc=at_cap[:at_cap.index(MARKER + "\n")])
        ok, out = s.judge(self.wire_and_doc(s, at_cap))
        self.assert_pass(ok, out, "a new amendment record names every change")
        over = doc_of_size(s.doc, (rec,), DOC_LIMIT_BYTES + 1)
        ok, out = s.judge(self.wire_and_doc(s, over))
        self.assert_banner_refused(
            ok, out, f"the document is {DOC_LIMIT_BYTES + 1} bytes, over the {DOC_LIMIT_BYTES}-byte limit",
            None, "head", UNPARSEABLE_3556, "UNPARSEABLE -")

    def test_ledger_size_cap_edge_is_exact(self):
        # At gate level the banner cap refuses first; the ledger parser keeps its own cap,
        # pinned here at the same edge.
        rec = record(DAY, path_item(MOD_RS))
        self.assertIsNone(ledger_error(doc_of_size(head_doc(), (rec,), DOC_LIMIT_BYTES)))
        self.assertEqual(
            ledger_error(doc_of_size(head_doc(), (rec,), DOC_LIMIT_BYTES + 1)),
            (f"the document is {DOC_LIMIT_BYTES + 1} bytes, over the {DOC_LIMIT_BYTES}-byte limit", None))

    def test_inline_html_rows_are_refused_at_their_line(self):
        s = self.scene("VOID")
        for name, fake, reason in PRE_INLINE_ROWS:
            with self.subTest(row=name):
                doc = with_ledger(s.doc, record(DAY, path_item(MOD_RS)), pre=fake + "\n\n")
                ok, out = s.judge(self.wire_and_doc(s, doc))
                self.assert_region_refused(ok, out, line_no(doc, fake))
                self.assertEqual(ledger_error(doc), (reason, line_no(doc, fake)), name)


# #6124 round 2, 3-agent vote (71472661) v9274-detector, option B. The base is read by the
# strict grammar only; while VOID or EXPIRED holds at both ends the head's pre-marker region
# must equal the range start's byte for byte (D-1, D-2); with LIVE at either end the head
# detector reads the head (D-5); a record item never reads like a banner line (D-6).
RULES_REL = "docs/compliance/CERT-AMENDMENT-LEDGER-RULES.md"
RELEASE_SHA = "b87af92e1b62322c2ef01087cb217abf4e873253"
RELEASE_DOC_SHA256 = "76dde9ce36719aa00b035dee3b10d10402e1959c52c8e2e0c7f5390ec1020421"
RELEASE_DOC_BYTES = 157453
RELEASE_PASS = "a new amendment record names every change"
# The three looser-detector lines the release doc carries (its lines 82, 1589 and 2083).
RELEASE_LOOSE = (
    "> first differ).** The certification **binds to** `e22bc93c`, but the",
    "**Binds to:** line at the head of this document (historical mint `e22bc93c`;",
    "STATUS=VOID — the doc makes no live claim; nothing to hold it to`. The §8",
)
NEW_LOOSE = "Binds to: the commit named below"
# D-5: the reviewer's three decoys and a soft line break split across two lines.
DECOYS = (
    ("entity_dash", ("## STATUS &mdash; **LIVE as of 2026-11-14**",)),
    ("parenthesised", ("## STATUS (LIVE as of 2026-11-14)",)),
    ("entity_letter", ("## STA&#84;US — **LIVE as of 2026-11-14**",)),
    ("soft_break", ("The STATUS of this certification is", "LIVE as of 2026-11-14.")),
    # Enclosed letters (category So, not a letter): only NFKC reads them as 'status'.
    ("enclosed_letters", ("## ⓈⓉⒶⓉⓊⓈ — **LIVE as of 2026-11-14**",)),
)
# A construct I4 refuses when it is new: a fence body naming an amendment.
I4_FENCE = ("```text", "the amendment ledger record of the release", "```")
DEEP_ENTITY = "## STA&amp;amp;amp;amp;#84;US of this note"
D6_ROWS = (
    ("heading", "## STATUS - **LIVE as of 2026-11-14**", "expected '### Amendment YYYY-MM-DD'"),
    ("paragraph", "STATUS: LIVE as of 2026-11-14", "expected '### Amendment YYYY-MM-DD'"),
    ("blockquote", "> ## STATUS - **LIVE as of 2026-11-14**", "expected '### Amendment YYYY-MM-DD'"),
    ("list_item", "- STATUS: LIVE", "expected an item line '- id: AI_MEMORY_FED_*' or '- path: <watched path>'"),
    ("table_cell", "| STATUS | LIVE |", "expected an item line '- id: AI_MEMORY_FED_*' or '- path: <watched path>'"),
)
D6_ITEMS = ("- id: AI_MEMORY_FED_STATUS_LIVE", "- id: AI_MEMORY_FED_BINDS",
            "- path: src/federation/status_live.rs")
BIG_REGION_LINES = 100_000


def release_shaped():
    """head_doc with the release doc's three looser-detector lines, ending in one line feed
    and no marker (the shape of the release doc)."""
    return head_doc().rstrip("\n") + "\n\n" + "\n\n".join(RELEASE_LOOSE) + "\n"


def on_release(base, *records):
    """The head the notice plans: BASE, the one join line feed, the marker, the records."""
    return base + "\n" + MARKER + "\n" + "".join(records)


class OptionBRegion(LedgerCase):
    """D-1..D-6 and R-1 (NOTICE-FIX-9274-r2 VOTE TALLY v9274-detector)."""

    def exact(self):
        return record(DAY, path_item(MOD_RS))

    def frozen_edit(self, status, edit, wire=True, rec=True):
        s = self.scene(status)
        head = with_ledger(edit(s.doc), self.exact()) if rec else edit(s.doc)
        if wire:
            return s.judge(self.wire_and_doc(s, head))
        return s.judge(s.commit({CERT_REL: head}, "doc only"))

    # R-1 / D-5 base ----------------------------------------------------------------------
    def test_r1_release_shaped_base_exact_record_passes(self):
        s = self.scene("VOID", base_doc=release_shaped())
        ok, out = s.judge(self.wire_and_doc(s, on_release(s.doc, self.exact())))
        self.assert_pass(ok, out, RELEASE_PASS, "the certification stays VOID")

    def test_r1_inherited_i4_construct_in_frozen_region_passes(self):
        base = release_shaped() + "\n" + "\n".join(I4_FENCE) + "\n"
        s = self.scene("VOID", base_doc=base)
        ok, out = s.judge(self.wire_and_doc(s, on_release(s.doc, self.exact())))
        self.assert_pass(ok, out, RELEASE_PASS, "the certification stays VOID")

    def test_r1_new_i4_construct_at_head_refused(self):
        s = self.scene("VOID", base_doc=release_shaped())
        doc = on_release(s.doc + "\n" + "\n".join(I4_FENCE) + "\n", self.exact())
        ok, out = s.judge(self.wire_and_doc(s, doc))
        # #9303: the new fence is a frozen-region edit, refused as such at its first line.
        self.assert_region_refused(ok, out, region_first_diff(s.doc, doc))
        self.assertEqual(ledger_error(doc)[0],
                         "a fence body naming an amendment or a status above the ledger")

    def test_r1_new_loose_line_at_head_refused(self):
        s = self.scene("VOID", base_doc=release_shaped())
        doc = on_release(s.doc + "\n" + NEW_LOOSE + "\n", self.exact())
        ok, out = s.judge(self.wire_and_doc(s, doc))
        self.assert_region_refused(ok, out, region_first_diff(s.doc, doc))

    def test_r1_inherited_loose_line_excused_once_only(self):
        s = self.scene("VOID", base_doc=release_shaped())
        doc = on_release(s.doc + "\n" + RELEASE_LOOSE[1] + "\n", self.exact())
        ok, out = s.judge(self.wire_and_doc(s, doc))
        # #9303: a second copy of the inherited line is a region edit; it never passes.
        self.assert_region_refused(ok, out, region_first_diff(s.doc, doc))
        # With the region identical, a second copy below the marker still finds the one
        # excuse used up and is refused by the looser detector at its own line.
        doc = on_release(s.doc, self.exact()) + "\n" + RELEASE_LOOSE[1] + "\n"
        ok, out = s.judge(self.wire_and_doc(s, doc))
        self.assertFalse(ok, out)
        self.assertEqual(out.split("\n")[0],
                         banner_line(LOOSE_BINDS, nth_line_no(doc, RELEASE_LOOSE[1], 2)), out)

    def test_r1_d5_strict_duplicate_base_refused(self):
        base = release_shaped() + "\n" + status_line("VOID") + "\n"
        s = self.scene("VOID", base_doc=base)
        ok, out = s.judge(self.wire_and_doc(s, on_release(s.doc, self.exact())))
        self.assert_banner_refused(ok, out, STRICT_STATUS_SECOND,
                                   nth_line_no(base, status_line("VOID"), 2), "base",
                                   DUPLICATE_3556, "DUPLICATE -")

    def test_r1_d5_strict_unparseable_base_refused(self):
        base = release_shaped().replace(status_line("VOID"), "> Banner prose.")
        s = self.scene("VOID", base_doc=base)
        ok, out = s.judge(self.wire_and_doc(s, on_release(s.doc, self.exact())))
        self.assert_banner_refused(ok, out, NO_STRICT_STATUS, None, "base",
                                   UNPARSEABLE_3556, "UNPARSEABLE -")

    # D-1 ---------------------------------------------------------------------------------
    def test_d1_insert_refused_at_its_line(self):
        ok, out = self.frozen_edit("VOID", lambda d: d.replace("(fixture)\n", "(fixture)\nNew.\n", 1))
        self.assert_region_refused(ok, out, 4)

    def test_d1_delete_refused_at_its_line(self):
        ok, out = self.frozen_edit(
            "VOID", lambda d: d.replace("# Enterprise federation certification (fixture)\n", "", 1))
        self.assert_region_refused(ok, out, 3)

    def test_d1_crlf_refused_as_frozen_region(self):
        ok, out = self.frozen_edit("VOID", lambda d: d.replace("(fixture)\n", "(fixture)\r\n", 1))
        self.assert_region_refused(ok, out, 3)

    def test_d1_bom_refused_as_frozen_region(self):
        ok, out = self.frozen_edit("VOID", lambda d: "\ufeff" + d)
        self.assert_region_refused(ok, out, 1)

    def test_d1_expired_both_ends_refused(self):
        ok, out = self.frozen_edit("EXPIRED", lambda d: d.replace("(fixture)\n", "(fixture)\nNew.\n", 1))
        self.assert_region_refused(ok, out, 4)

    def test_d1_doc_only_edit_refused(self):
        ok, out = self.frozen_edit("VOID", lambda d: d.replace("(fixture)\n", "(fixture)\nNew.\n", 1),
                                   wire=False, rec=False)
        self.assert_region_refused(ok, out, 4)

    def test_d1_doc_only_edit_with_ledger_refused(self):
        s = self.scene("VOID", base_doc=with_ledger(head_doc(), self.exact()))
        head = s.doc.replace("(fixture)\n", "(fixture)\nNew.\n", 1)
        ok, out = s.judge(s.commit({CERT_REL: head}, "doc only"))
        self.assert_region_refused(ok, out, 4)

    def test_d1_moved_marker_refused(self):
        base = with_ledger(head_doc(), self.exact())
        s = self.scene("VOID", base_doc=base)
        # The marker moves up above the table; what followed it cannot stay after the marker.
        head = head_doc().split("| caveat")[0] + MARKER + "\n" + self.exact() + record(
            LATER_DAY, path_item(MOD_RS))
        ok, out = s.judge(self.wire_and_doc(s, head))
        self.assert_region_refused(ok, out, line_no(head, MARKER))

    def test_d1_duplicated_marker_refused(self):
        s = self.scene("VOID")
        head = with_ledger(s.doc, self.exact(), pre=MARKER + "\n\n")
        ok, out = s.judge(self.wire_and_doc(s, head))
        self.assertFalse(ok, out)
        self.assertEqual(out.split("\n"), [reason_line(
            "the ledger marker line appears 2 times, expected exactly once")], out)

    def test_d1_unit_pre_region_and_diff(self):
        doc = head_doc().encode("utf-8")
        marked = with_ledger(head_doc(), self.exact()).encode("utf-8")
        self.assertEqual(cert.pre_region(doc, "base"), (doc, False))
        self.assertEqual(cert.pre_region(marked, "head"), (doc, True))
        twice = (with_ledger(head_doc(), pre=MARKER + "\n\n")).encode("utf-8")
        with self.assertRaises(cert.GateError) as caught:
            cert.pre_region(twice, "head")
        self.assertEqual(f"{GATE_PREFIX}: ERROR — {caught.exception} (fail-closed)",
                         REGION_MARKERS_LINE.format(side="head", count=2))
        strict = lambda b: cert.banner_scan(b, capped=False, mode=cert.SCAN_STRICT)
        self.assertIsNone(cert.frozen_region_diff(doc, marked, strict(doc), strict(marked)))
        flipped = with_ledger(head_doc("EXPIRED"), self.exact()).encode("utf-8")
        self.assertIsNone(cert.frozen_region_diff(doc, flipped, strict(doc), strict(flipped)))
        edited = marked.replace(b"(fixture)\n", b"(fixture) \n", 1)
        self.assertEqual(cert.frozen_region_diff(doc, edited, strict(doc), strict(edited)), 3)

    # D-2 ---------------------------------------------------------------------------------
    def test_d2_ledger_join_bytes_pinned(self):
        self.assertEqual(cert.ledger_join(b"a\n"), b"\n")
        self.assertEqual(cert.ledger_join(b"a\n\n"), b"")
        self.assertEqual(cert.ledger_join(b"a"), b"\n\n")
        self.assertEqual(cert.ledger_join(b"\n"), b"")

    def test_d2_single_line_feed_base_joins_exactly(self):
        s = self.scene("VOID", base_doc=release_shaped())
        missing = s.doc + MARKER + "\n" + self.exact()
        extra = s.doc + "\n\n" + MARKER + "\n" + self.exact()
        for name, head in (("missing_blank", missing), ("extra_blank", extra)):
            with self.subTest(row=name):
                ok, out = s.judge(self.wire_and_doc(s, head))
                self.assertFalse(ok, out)
                self.assertNotIn(RELEASE_PASS, out)

    # D-3 ---------------------------------------------------------------------------------
    def test_d3_release_shape_one_byte_change_refused(self):
        s = self.scene("VOID", base_doc=release_shaped())
        head = on_release(s.doc.replace("Quoted prose", "Quoted prose!", 1), self.exact())
        ok, out = s.judge(self.wire_and_doc(s, head))
        self.assert_region_refused(ok, out, line_no(head, "> Amendment (2026-08-29, history). "
                                                          "Quoted prose!, not a record."))

    def test_d3_real_release_range_passes(self):
        require_commit(self, RELEASE_SHA, "release commit")
        self.use_real_clock()  # W-4: the real range is judged by the real calendar
        # #6427 / #9996 / #10575: RELEASE_SHA..HEAD fails closed (either on pre-marker region
        # diff while HEAD is VOID, or on amendment ledger once HEAD is re-issued to LIVE).
        # In a scratch clone where the pre-marker region is restored to RELEASE_SHA's exact bytes
        # while keeping HEAD's ledger, #6427 detects AI_MEMORY_FED_PEER_FINGERPRINTS &
        # AI_MEMORY_FED_REQUIRE_WRITE_SIG, and once a dated rule-B record names them, the real
        # RELEASE_SHA pre-marker region passes with RELEASE_PASS (D-3 end-to-end).
        SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
        scratch = Path(tempfile.mkdtemp(prefix="d3-real-6427.", dir=str(SCRATCH_ROOT)))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        subprocess.run(["git", "clone", "-q", "--shared", "--no-checkout", str(HARNESS_ROOT), str(scratch)],
                       check=True)
        mb = cert.resolve_merge_base(HARNESS_ROOT, RELEASE_SHA, "HEAD")
        if mb is not None and cert.read_blob(HARNESS_ROOT, mb, CERT_REL) is not None:
            ok, out = cert.check_change(HARNESS_ROOT, RELEASE_SHA, "HEAD")
        else:
            # #10719: after squashed promotion onto main, merge-base(RELEASE_SHA, HEAD) predates
            # CERT_REL. On shallow CI clones (--depth=1 replay fetch), git clone --shared omits
            # unreferenced fetched commits, so bring RELEASE_SHA into scratch from HARNESS_ROOT
            # before re-parenting HEAD's exact tree onto RELEASE_SHA.
            has_rel = subprocess.run(
                ["git", "-C", str(scratch), "cat-file", "-e", RELEASE_SHA + "^{commit}"],
                capture_output=True, check=False,
            )
            if has_rel.returncode != 0:
                subprocess.run(
                    ["git", "-C", str(scratch), "fetch", "-q", "--no-tags", "--depth=1",
                     str(HARNESS_ROOT), RELEASE_SHA],
                    check=True, capture_output=True,
                )
            reparented = subprocess.check_output(
                ["git", "-C", str(scratch), "-c", "commit.gpgsign=false",
                 "-c", "user.name=Test", "-c", "user.email=amendment-test@localhost",
                 "commit-tree", "HEAD^{tree}", "-p", RELEASE_SHA,
                 "-m", "d3 head tree on RELEASE_SHA"],
                text=True,
            ).strip()
            subprocess.run(["git", "-C", str(scratch), "update-ref", "--no-deref", "HEAD", reparented],
                           check=True, capture_output=True)
            ok, out = cert.check_change(scratch, RELEASE_SHA, "HEAD")
        self.assertFalse(ok, out)
        self.assertTrue(
            "pre-marker region" in out or "amendment ledger" in out,
            out,
        )
        subprocess.run(["git", "-C", str(scratch), "read-tree", "HEAD"], check=True)
        subprocess.run(["git", "-C", str(scratch), "checkout", "-q", "HEAD", "--", CERT_REL], check=True)
        doc_path = scratch / CERT_REL
        release_blob = subprocess.check_output(["git", "-C", str(HARNESS_ROOT), "show", f"{RELEASE_SHA}:{CERT_REL}"])
        head_text = doc_path.read_text(encoding="utf-8")
        src_pfx = "src" + "/"
        fed_dir = src_pfx + "federation"
        changed_paths = set(cert.changed_paths(scratch, RELEASE_SHA, "HEAD"))
        # Post-RELEASE_SHA files moved into workspace crates or decomposed before HEAD
        # are absent from RELEASE_SHA..HEAD's tree diff even though HEAD's ledger
        # legitimately records them against the PR base.
        raw_tail = head_text[head_text.index(MARKER):].splitlines()
        kept_lines = [raw_tail[0]]
        cur_heading = None
        cur_items = []
        for line in raw_tail[1:]:
            if line.startswith("### "):
                if cur_heading is not None and cur_items:
                    kept_lines.extend(["", cur_heading, "", *cur_items])
                cur_heading = line
                cur_items = []
            elif line.startswith("- path: "):
                if line[len("- path: "):].strip() in changed_paths:
                    cur_items.append(line)
            elif line.startswith("- id: "):
                cur_items.append(line)
            elif line.strip():
                cur_items.append(line)
        if cur_heading is not None and cur_items:
            kept_lines.extend(["", cur_heading, "", *cur_items])
        ledger_tail = "\n".join(kept_lines) + "\n"
        base_doc = release_blob.decode("utf-8").rstrip("\n") + "\n\n" + ledger_tail
        today = REAL_UTC_TODAY().isoformat()
        d3_paths = [
            f"{fed_dir}/capped_body.rs",
            f"{fed_dir}/inbound_taint.rs",
            f"{fed_dir}/outbound_scope_serve.rs",
            f"{fed_dir}/outbound_scope_serve_tests.rs",
            f"{fed_dir}/peer_reputation.rs",
            f"{fed_dir}/push_dlq_cap.rs",
            f"{fed_dir}/push_lanes.rs",
            f"{fed_dir}/quorum.rs",
            f"{fed_dir}/rewind_intent.rs",
            f"{fed_dir}/sync_daemon_push.rs",
            f"{src_pfx}models/peer_posture.rs",
        ]
        doc_path.write_text(
            base_doc
            + f"\n### Amendment {today}\n\n"
            + "- id: AI_MEMORY_FED_DISABLE_AUTO_DEQUARANTINE\n"
            + "- id: AI_MEMORY_FED_PEER_FINGERPRINTS\n"
            + "- id: AI_MEMORY_FED_PEER_OUTBOUND_SCOPE\n"
            + "- id: AI_MEMORY_FED_PEER_QUARANTINE_THRESHOLD\n"
            + "- id: AI_MEMORY_FED_PEER_REPUTATION_WINDOW_SECS\n"
            + "- id: AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED\n"
            + "- id: AI_MEMORY_FED_QUORUM_PEERS\n"
            + "- id: AI_MEMORY_FED_REQUIRE_\n"
            + "- id: AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT\n"
            + "- id: AI_MEMORY_FED_REQUIRE_WRITE_SIG\n"
            + "- id: AI_MEMORY_FED_SKIP_PRIVATE_PUSH\n"
            + "".join(f"- path: {p}\n" for p in d3_paths if p in changed_paths),
            encoding="utf-8",
        )
        subprocess.run(["git", "-C", str(scratch), "add", CERT_REL], check=True)
        subprocess.run(
            ["git", "-C", str(scratch), "-c", "commit.gpgsign=false",
             "-c", "user.name=Test", "-c", "user.email=amendment-test@localhost",
             "commit", "-q", "-m", "d3 scratch amendment"],
            check=True,
        )
        ok2, out2 = cert.check_change(scratch, RELEASE_SHA, "HEAD")
        self.assert_pass(ok2, out2, RELEASE_PASS)

    def test_w4_d3_form_range_with_todays_record_passes(self):
        """W-4 (#9321, umbrella #8185): D-3's form (release-shaped base, one join line feed,
        the marker, one record) whose record is dated the real UTC today. A truthful record is
        dated today, so the judgement must not depend on the pinned test clock."""
        today = REAL_UTC_TODAY()
        self.use_real_clock(today)
        today = today.isoformat()
        s = self.scene("VOID", base_doc=release_shaped())
        head = on_release(s.doc, record(today, path_item(MOD_RS)))
        ok, out = s.judge(self.wire_and_doc(s, head))
        self.assert_pass(ok, out, RELEASE_PASS)

    def judge_dated(self, offset_days):
        """D-3's form with one record dated the real today plus OFFSET_DAYS, under the real
        clock. Returns (ok, out, head_doc, day)."""
        today = REAL_UTC_TODAY()
        self.use_real_clock(today)
        day = (today + datetime.timedelta(days=offset_days)).isoformat()
        s = self.scene("VOID", base_doc=release_shaped())
        head = on_release(s.doc, record(day, path_item(MOD_RS)))
        ok, out = s.judge(self.wire_and_doc(s, head))
        return ok, out, head, day

    def test_w4_real_clock_today_and_next_day_pass(self):
        for offset in range(cert.LEDGER_DATE_SKEW_DAYS + 1):
            with self.subTest(offset=offset):
                ok, out, _head, _day = self.judge_dated(offset)
                self.assert_pass(ok, out, RELEASE_PASS)

    def test_w4_real_clock_beyond_the_skew_is_refused_with_the_exact_reason(self):
        offset = cert.LEDGER_DATE_SKEW_DAYS + 2  # today + 3 days
        ok, out, head, day = self.judge_dated(offset)
        today = (datetime.date.fromisoformat(day) - datetime.timedelta(days=offset)).isoformat()
        self.assert_refused(ok, out, reason_line(
            f"record dated {day} is after the runner's UTC date {today} "
            f"plus {cert.LEDGER_DATE_SKEW_DAYS} day", line_no(head, f"### Amendment {day}")))

    # D-4 ---------------------------------------------------------------------------------
    def test_d4_tracked_region_pinned_to_release_doc(self):
        import hashlib
        blob = (HARNESS_ROOT / CERT_REL).read_bytes()
        region, marked = cert.pre_region(blob, "head")
        self.assertTrue(marked)
        self.assertEqual(region[-1:], b"\n")
        strict = cert.banner_scan(blob, capped=True, mode=cert.SCAN_STRICT)
        if strict.status == "LIVE":
            self.assertRegex(strict.bound, r"^[0-9a-f]{40}$")
        else:
            self.assertEqual(len(region) - 1, RELEASE_DOC_BYTES)
            self.assertEqual(hashlib.sha256(region[:-1]).hexdigest(), RELEASE_DOC_SHA256)

    def test_d4_rule_text_in_rules_file_only(self):
        rules = " ".join((HARNESS_ROOT / RULES_REL).read_text(encoding="utf-8").split())
        doc = " ".join((HARNESS_ROOT / CERT_REL).read_text(encoding="utf-8").split())
        for needle in (ITEM_ORDER, PATH_RESTRICTION, "Example record:"):
            self.assertIn(needle, rules)
            self.assertNotIn(needle, doc)

    def test_d4_gate_has_no_carve_out(self):
        text = GATE_PATH.read_text(encoding="utf-8")
        for needle in (RELEASE_SHA[:8], RELEASE_DOC_SHA256[:16], "admission", "legacy base"):
            self.assertNotIn(needle, text)

    # D-5 ---------------------------------------------------------------------------------
    def live_scene_rows(self):
        """(name, scene, head doc, decoy lines) for LIVE -> VOID and VOID -> LIVE."""
        for name, lines in DECOYS:
            tail = "\n" + "\n".join(lines) + "\n"
            s = self.scene("LIVE", bind_genesis=True)
            yield f"live_to_void_{name}", s, head_doc("VOID") + tail, lines
            s = self.scene("VOID")
            yield f"void_to_live_{name}", s, head_doc("LIVE", s.genesis) + tail, lines

    def test_d5_live_end_runs_head_detector(self):
        for name, s, doc, lines in self.live_scene_rows():
            with self.subTest(row=name):
                ok, out = s.judge(self.wire_and_doc(s, doc))
                self.assertFalse(ok, out)
                self.assertEqual(out.split("\n")[0], banner_line(LOOSE_STATUS, line_no(doc, lines[-1])), out)

    def test_d5_frozen_decoys_refused_as_region(self):
        for name, lines in DECOYS:
            with self.subTest(row=name):
                s = self.scene("VOID")
                doc = with_ledger(s.doc + "\n".join(lines) + "\n\n", self.exact())
                ok, out = s.judge(self.wire_and_doc(s, doc))
                self.assert_region_refused(ok, out, line_no(doc, lines[0]))

    def test_d5_head_detector_extra_arms(self):
        rows = (("over_cap", "x" * (PRE_LINE_LIMIT_BYTES + 1),
                 f"a line over {PRE_LINE_LIMIT_BYTES} bytes the head detector does not read"),
                ("non_ascii_letter", f"Note {HOMOGLYPH_E}nd.", NON_ASCII_LETTER),
                ("deep_entity", DEEP_ENTITY, LOOSE_STATUS))
        for name, line, reason in rows:
            with self.subTest(row=name):
                s = self.scene("LIVE", bind_genesis=True)
                doc = head_doc("VOID") + "\n" + line + "\n"
                ok, out = s.judge(self.wire_and_doc(s, doc))
                self.assertFalse(ok, out)
                self.assertEqual(out.split("\n")[0], banner_line(reason, line_no(doc, line)), out)

    # D-6 ---------------------------------------------------------------------------------
    def test_d6_post_marker_constructs_refused(self):
        for name, line, reason in D6_ROWS:
            with self.subTest(row=name):
                s = self.scene("VOID")
                rec = self.exact() if name in ("heading", "paragraph", "blockquote") else ""
                body = (rec + "\n" + line + "\n") if rec else (
                    f"\n### Amendment {DAY}\n\n{line}\n")
                doc = with_ledger(s.doc, body)
                # The record grammar refuses the construct at its line (the parser row); the
                # gate refuses the range too (the frozen head's loose scan may name it first).
                self.assertEqual(ledger_error(doc), (reason, line_no(doc, line)))
                ok, out = s.judge(self.wire_and_doc(s, doc))
                self.assertFalse(ok, out)
                self.assertNotIn(RELEASE_PASS, out)

    def test_d6_banner_like_items_refused(self):
        for item in D6_ITEMS:
            with self.subTest(item=item):
                s = self.scene("VOID")
                doc = with_ledger(s.doc, record(DAY, item, path_item(MOD_RS))
                                  if item.startswith("- id:") else record(DAY, item))
                self.assertEqual(ledger_error(doc), (ITEM_BANNER, line_no(doc, item)))
                ok, out = s.judge(self.wire_and_doc(s, doc))
                self.assertFalse(ok, out)
                self.assertNotIn(RELEASE_PASS, out)

    # Bounds ------------------------------------------------------------------------------
    def test_head_detector_and_region_diff_bounded_at_100k_lines(self):
        body = ("Plain prose line for the bound.\n" * BIG_REGION_LINES).encode("utf-8")
        doc = head_doc().encode("utf-8") + body
        marked = doc + (MARKER + "\n" + self.exact()).encode("utf-8")
        start = time.monotonic()
        banner = cert.banner_scan(marked, capped=True, mode=cert.SCAN_HEAD)
        scan_s = time.monotonic() - start
        strict = cert.banner_scan(doc, capped=False, mode=cert.SCAN_STRICT)
        start = time.monotonic()
        edited = marked.replace(b"bound.\n" + MARKER.encode(), b"bound!\n\n" + MARKER.encode(), 1)
        line = cert.frozen_region_diff(doc, edited, strict, strict)
        diff_s = time.monotonic() - start
        self.assertEqual(banner.problems, ())
        self.assertEqual(line, doc.count(b"\n"))
        self.assertLess(scan_s, PARSE_BOUND_S)
        self.assertLess(diff_s, FAST_BOUND_S)

    def test_r6_over_cap_base_skips_the_loose_excuse_scan(self):
        """R-6: the base is read uncapped (strict grammar only, linear), but the looser
        excuse scan of the base runs only while the base is within the document cap. A base
        over the cap can never equal a capped head's frozen region, so the change is refused
        either way, without the slowest scan."""
        pad = "Plain prose line for the base bound.\n"
        base = head_doc() + pad * (cert.LEDGER_MAX_DOC_BYTES // len(pad) + 1)
        s = self.scene("VOID", base_doc=base)
        calls = []
        excuse = cert.base_excuse
        self.addCleanup(setattr, cert, "base_excuse", excuse)
        cert.base_excuse = lambda blob: calls.append(len(blob)) or excuse(blob)
        ok, out = s.judge(self.wire_and_doc(s, with_ledger(head_doc(), self.exact())))
        self.assertFalse(ok, out)
        self.assertIn("is frozen while the certification is VOID or EXPIRED at both ends", out)
        self.assertEqual(calls, [])
        # #9303: a differing region is now refused before the excuse scan, so the row
        # above no longer reaches the cap. Keep the region byte-identical and put the
        # base over the cap below the marker (ledger records the base parser accepts): the
        # cap alone must keep the scan from running.
        record = self.exact()
        rows = record * (cert.LEDGER_MAX_DOC_BYTES // len(record) + 1)
        s = self.scene("VOID", base_doc=with_ledger(head_doc(), rows))
        del calls[:]
        ok, out = s.judge(self.wire_and_doc(s, with_ledger(head_doc(), record)))
        self.assertFalse(ok, out)
        self.assertIn("of the base ledger", out)
        self.assertEqual(calls, [])


def _raw_tracked_doc():
    return (HARNESS_ROOT / CERT_REL).read_text(encoding="utf-8")


def _tracked_as_void(text):
    """Return `text` unchanged when VOID/EXPIRED, or with only its strict LIVE banner/bind
    lines flipped to VOID so #9303/#9338 frozen-region tests exercise the real doc body
    both before and after a §7 LIVE re-issue."""
    strict = cert.banner_scan(text.encode("utf-8"), capped=True, mode=cert.SCAN_STRICT)
    if strict.status != "LIVE":
        return text
    out = []
    for line in text.split("\n"):
        if line.startswith("**Binds to:**"):
            out.append("Last LIVE bind (historical, no live bind while VOID):" + line[len("**Binds to:**"):])
        elif line.startswith("## STATUS — **LIVE as of"):
            out.append(line.replace("**LIVE as of", "**VOID as of", 1))
        else:
            out.append(line)
    return "\n".join(out)


def _derive_tracked_lines():
    text = _tracked_as_void(_raw_tracked_doc())
    lines = text.split("\n")
    marker_line = lines.index(MARKER) + 1
    status_line = next(i + 1 for i, l in enumerate(lines) if "**VOID as of" in l)
    _reason, i4_line = ledger_error(text)
    return marker_line, marker_line - 1, status_line, i4_line


# #9303 / #9304 / #9305: the tracked cert doc (docs/compliance/...CERTIFICATION.md at HEAD),
# its frozen-region refusal reason, its head-detector state and the rules file's reachability.
TRACKED_MARKER_LINE, TRACKED_LAST_PRE_LINE, TRACKED_STATUS_LINE, TRACKED_I4_LINE = _derive_tracked_lines()
TRACKED_INSERTED = "Inserted prose for the frozen-region row."
TRACKED_APPENDED = "x"
I4_EMPHASIS = "emphasis naming an amendment or a status above the ledger"
# The live CI range of PR 9274 (chain tip before it, its round-3 head): the chain tip's
# pre-marker region carries the #9177 firing at the STATUS line.
CHAIN_TIP_9274 = "46c12050706160ca6912077464e8dd6fa7744809"
HEAD_9274_R3 = "40cb1ad4539cd50c20125a210f454cb27c666d82"
# X-3: CI sets CI=true; there a missing real-range commit fails the cell, never skips it.
CI_ENV = "CI"
REPLAY_FETCH_FLAG = "--print-replay-shas"
# X-1 / X-2: literal first lines of the two marker refusals.
MARKER_TWICE_HEAD_LINE = (
    GATE_PREFIX + ": ERROR — amendment ledger (head): the ledger marker line appears 2 times, "
    "expected exactly once in " + CERT_REL + " (fail-closed)")
MARKERS_TWICE_START_LINE = (
    GATE_PREFIX + ": ERROR — the start of the range holds the '" + MARKER + "' line 2 times, so "
    "its pre-marker region of " + CERT_REL + " is not defined (#6124) (fail-closed)")
RANGE_9274_FIRST_DIFF = TRACKED_STATUS_LINE
# #9305: the head detector (SCAN_HEAD) on the tracked doc; every line here is re-issue work.
TRACKED_SCAN_HEAD_PAIR = ("DUPLICATE", "DUPLICATE")
TRACKED_BINDS_LIKE_LINES = (82, 289, 976, 1344, 1593, 1594, 1614, 1635, 1883, 2029, 2089, 2146)
TRACKED_STATUS_LIKE_LINES = (1617, 1634, 1785, 1848, 1890, 1977, 2030, 2082, 2088, 2089, 2119,
                             2144)
TRACKED_REFUSAL_COUNT = 24
TRACKED_REFUSAL_LINE_COUNT = 23  # :2089 is both Binds-like and STATUS-like
REFUSAL_COUNT_SENTENCE = "24 refusals on 23 lines"
RULES_REISSUE_HEADING = "## Re-issue work: lines the head detector refuses (#9305)"
# #9304: the indexes that link the cert doc also link the rules file.
DOCS_INDEXES = ("docs/README.md", "docs/compliance/index.html")
RULES_FILE_NAME = "CERT-AMENDMENT-LEDGER-RULES.md"


def _edit_line(n, fn):
    def edit(lines):
        lines[n - 1] = fn(lines[n - 1])
        return lines
    return edit


def _delete_line(n):
    def edit(lines):
        del lines[n - 1]
        return lines
    return edit


def _insert_line(n, text):
    def edit(lines):
        lines.insert(n - 1, text)
        return lines
    return edit


# (name, edit of the tracked doc's lines, first differing line). Every kind of D-1 difference.
TRACKED_ROWS = (
    ("crlf_line_3", _edit_line(3, lambda s: s + "\r"), 3),
    ("byte_appended_status_line", _edit_line(TRACKED_STATUS_LINE, lambda s: s + TRACKED_APPENDED),
     TRACKED_STATUS_LINE),
    ("flip_plus_byte_status_line", _edit_line(
        TRACKED_STATUS_LINE, lambda s: s.replace("**VOID as of", "**EXPIRED as of", 1)
        + TRACKED_APPENDED), TRACKED_STATUS_LINE),
    ("deleted_line_3", _delete_line(3), 3),
    ("inserted_line_1", _insert_line(1, TRACKED_INSERTED), 1),
    ("inserted_line_24", _insert_line(24, TRACKED_INSERTED), 24),
    ("i4_line_edited", _edit_line(TRACKED_I4_LINE, lambda s: s + TRACKED_APPENDED), TRACKED_I4_LINE),
    ("moved_marker", _delete_line(TRACKED_LAST_PRE_LINE), TRACKED_LAST_PRE_LINE),
    ("last_pre_marker_line", _edit_line(TRACKED_LAST_PRE_LINE, lambda s: TRACKED_INSERTED),
     TRACKED_LAST_PRE_LINE),
)


def tracked_doc():
    return _tracked_as_void(_raw_tracked_doc())


def tracked_edit(edit):
    return "\n".join(edit(tracked_doc().split("\n")))


class TrackedDocFrozenReason9303(LedgerCase):
    """#9303: on the TRACKED cert doc every frozen-region difference is refused with the
    frozen-region reason naming the first differing line, never the I4 emphasis reason."""

    # guard cell: green on base c12faaf08909ce250a78040ea10f91f8b9cae56f
    def test_9303_tracked_doc_shape(self):
        lines = tracked_doc().split("\n")
        self.assertEqual(lines[TRACKED_MARKER_LINE - 1], MARKER)
        self.assertEqual(lines.count(MARKER), 1)
        self.assertEqual(lines[TRACKED_LAST_PRE_LINE - 1], "")
        self.assertIn("**VOID as of", lines[TRACKED_STATUS_LINE - 1])
        # The line the old gate named: honest release bytes with I4-shaped emphasis.
        self.assertEqual(ledger_error(tracked_doc()), (I4_EMPHASIS, TRACKED_I4_LINE))

    def tracked_scene(self, today=None):
        if today is not None:
            self.use_real_clock(today)  # the cell's one read, held per subtest
        return self.scene("VOID", base_doc=tracked_doc())

    def test_9303_tracked_rows_with_record_refused_as_frozen_region(self):
        today = self.use_real_clock()
        day = tracked_day(today, tracked_doc())
        for name, edit, line in TRACKED_ROWS:
            with self.subTest(row=name):
                s = self.tracked_scene(today)
                head = tracked_edit(edit) + record(day, path_item(MOD_RS))
                ok, out = s.judge(self.wire_and_doc(s, head))
                self.assert_region_refused(ok, out, line)
                self.assertNotIn(I4_EMPHASIS, out)

    def test_9303_tracked_rows_doc_only_refused_as_frozen_region(self):
        for name, edit, line in TRACKED_ROWS:
            with self.subTest(row=name):
                s = self.tracked_scene()
                ok, out = s.judge(s.commit({CERT_REL: tracked_edit(edit)}, "doc only"))
                self.assert_region_refused(ok, out, line)
                self.assertNotIn(I4_EMPHASIS, out)

    def test_9303_tracked_rows_wire_without_record_refused_as_frozen_region(self):
        for name, edit, line in TRACKED_ROWS:
            with self.subTest(row=name):
                s = self.tracked_scene()
                ok, out = s.judge(self.wire_and_doc(s, tracked_edit(edit)))
                self.assert_region_refused(ok, out, line)

    # guard cell: green on base c12faaf08909ce250a78040ea10f91f8b9cae56f
    def test_9303_tracked_unchanged_region_exact_record_passes(self):
        judge_tracked_exact_record(self, tracked_doc(), self.use_real_clock())

    # guard cell: green on base c12faaf08909ce250a78040ea10f91f8b9cae56f
    def test_9303_tracked_two_markers_keep_their_reason(self):
        """A region that is not defined (two marker lines) is not a frozen-region difference:
        it keeps its own refusal reason (I-A: reasons change only for frozen-region causes)."""
        s = self.tracked_scene()
        head = tracked_edit(_insert_line(TRACKED_I4_LINE, MARKER))
        ok, out = s.judge(self.wire_and_doc(s, head))
        self.assertFalse(ok, out)
        self.assertEqual(out.split("\n")[0], MARKER_TWICE_HEAD_LINE, out)

    # guard cell: green on base c12faaf08909ce250a78040ea10f91f8b9cae56f
    def test_9303_two_markers_at_both_ends_untouched_doc_refused(self):
        """X-1: the backstop in _judge. Both ends hold the marker twice, the cert doc is not
        touched, one unrelated path changes: only the backstop refuses (the early compare raises
        and is swallowed), with the markers reason naming the range start."""
        two = tracked_doc() + "\n" + MARKER + "\n"
        s = self.scene("VOID", base_doc=two)
        ok, out = s.judge(s.commit(s.touch_wire(UNRELATED_RS), "unrelated change"))
        self.assertFalse(ok, out)
        self.assertEqual(out.split("\n")[0], MARKERS_TWICE_START_LINE, out)

    def test_9303_real_range_9274_refused_as_frozen_region(self):
        for sha in (CHAIN_TIP_9274, HEAD_9274_R3):
            require_commit(self, sha, "commit")
        self.use_real_clock()  # W-4: real commits, so the real clock
        ok, out = cert.check_change(HARNESS_ROOT, CHAIN_TIP_9274, HEAD_9274_R3)
        self.assert_region_refused(ok, out, RANGE_9274_FIRST_DIFF)

    # guard cell: green on base c12faaf08909ce250a78040ea10f91f8b9cae56f
    def test_9303_tracked_region_diff_bounded(self):
        """The region compare stays linear on the tracked doc padded past 100K lines."""
        pad = "Plain prose line for the tracked bound.\n" * BIG_REGION_LINES
        lines = tracked_doc().split("\n")
        base = "\n".join(lines[:TRACKED_LAST_PRE_LINE - 1]) + "\n" + pad + "\n".join(
            lines[TRACKED_LAST_PRE_LINE - 1:])
        head = base.replace("tracked bound.\n\n" + MARKER, "tracked bound!\n\n" + MARKER, 1)
        base_b, head_b = base.encode("utf-8"), head.encode("utf-8")
        strict = cert.banner_scan(base_b, capped=False, mode=cert.SCAN_STRICT)
        start = time.monotonic()
        line = cert.frozen_region_diff(base_b, head_b, strict, strict)
        elapsed = time.monotonic() - start
        self.assertEqual(line, TRACKED_LAST_PRE_LINE - 1 + BIG_REGION_LINES)
        self.assertLess(elapsed, FAST_BOUND_S)


# #9338: the ledger is append-only, so the tracked doc grows by one record per federation change.
# These cells append 1, 2 and 3 later records to a COPY of the tracked doc (a scene under
# .local-runs/, never the tracked file) and hold the tracked-doc cells to the invariant.
TRACKED_FIRST_RECORD = "### Amendment 2026-11-14"
APPEND_COUNTS = (1, 2, 3)
ONE_DAY = datetime.timedelta(days=1)
# Day offsets from the cell's pinned today for a run of later records: non-decreasing, not all
# the same day, and never past today plus LEDGER_DATE_SKEW_DAYS (1). Run COUNT takes the first
# COUNT offsets, so 2 and 3 appended records end one day after the pinned today.
APPEND_RUN_OFFSETS = (0, 1, 1)
AMENDMENT_PREFIX = "### Amendment "
FIRST_RECORD_CHANGED = "the tracked ledger's first record changed"


def tracked_record_days(blob):
    """The dates of every record of the tracked doc's ledger, in order."""
    records = cert.parse_ledger(blob if isinstance(blob, bytes) else blob.encode("utf-8"),
                                "head", region_frozen=True)
    return [datetime.date.fromisoformat(r.lines[0][len(AMENDMENT_PREFIX):]) for r in records]


def tracked_last_day():
    return tracked_record_days(tracked_doc())[-1]


def append_run_days(today, count):
    """ISO dates of COUNT records appended after the tracked ledger: today plus the first COUNT
    APPEND_RUN_OFFSETS days. TODAY is never earlier than the tracked last date plus one day."""
    return [(today + datetime.timedelta(days=n)).isoformat() for n in APPEND_RUN_OFFSETS[:count]]


def tracked_with_appended(days):
    """A copy of the tracked doc text with one later record per ISO date in DAYS."""
    return tracked_doc() + "".join(record(day, path_item(MOD_RS)) for day in days)


def tracked_day(today, doc):
    """The day a record appended to DOC (the copy under judgement) carries: the later of the
    copy's last record date and TODAY (read once per cell by the caller). The day derives from
    the copy, never from the tracked file, so a copy that already holds later records still
    gets a record that does not decrease (#9338)."""
    return max(tracked_record_days(doc)[-1], today).isoformat()


def assert_tracked_ledger_shape(case, blob):
    """The historical anchor stays pinned, every record parses and dates do not decrease; the
    record COUNT is not pinned, because the ledger is append-only (#9338)."""
    records = cert.parse_ledger(blob, "head", region_frozen=True)
    case.assertGreaterEqual(len(records), 1)
    if records[0].lines[0] != TRACKED_FIRST_RECORD:
        case.fail(f"{FIRST_RECORD_CHANGED}: got {records[0].lines[0]!r}, want {TRACKED_FIRST_RECORD!r}")
    days = tracked_record_days(blob)
    # A second guard behind parse_ledger, which already raises LedgerError on a decreasing date.
    case.assertEqual(days, sorted(days), "record dates must not decrease")


def judge_tracked_exact_record(case, doc, today):
    """Judge one more record, dated tracked_day(), appended to DOC (a tracked-doc copy) under
    the clock TODAY, which the caller read once for the cell."""
    case.use_real_clock(today)
    day = tracked_day(today, doc)
    s = case.scene("VOID", base_doc=doc)
    head = doc + record(day, path_item(MOD_RS))
    ok, out = s.judge(case.wire_and_doc(s, head))
    case.assert_pass(ok, out, RELEASE_PASS, "the certification stays VOID")


class TrackedLedgerAppend9338(LedgerCase):
    """#9338: every valid append to the tracked ledger keeps the tracked-doc cells green; every
    invalid ledger is refused with the exact reason."""

    def append_today(self):
        """The cell's one clock read: the real UTC day, or the day after the tracked ledger's
        last record when the real day is not yet past it. Pinned once for the cell."""
        return self.use_real_clock(max(tracked_last_day() + ONE_DAY, REAL_UTC_TODAY()))

    def test_9338_append_one_two_three_records_keeps_the_ledger_cells_green(self):
        today = self.append_today()
        for count in APPEND_COUNTS:
            with self.subTest(appended=count):
                doc = tracked_with_appended(append_run_days(today, count))
                assert_tracked_ledger_shape(self, doc.encode("utf-8"))
                judge_tracked_exact_record(self, doc, today)

    def test_9338_shape_helper_names_a_changed_first_record(self):
        changed = tracked_doc().replace(TRACKED_FIRST_RECORD, AMENDMENT_PREFIX + DAY, 1)
        with self.assertRaises(AssertionError) as caught:
            assert_tracked_ledger_shape(self, changed.encode("utf-8"))
        self.assertEqual(str(caught.exception), (
            f"{FIRST_RECORD_CHANGED}: got {AMENDMENT_PREFIX + DAY!r}, "
            f"want {TRACKED_FIRST_RECORD!r}"))

    def test_9338_decreasing_date_is_refused_with_the_exact_reason(self):
        today = self.append_today()
        for count in APPEND_COUNTS:
            with self.subTest(appended=count):
                days = append_run_days(today, count)
                day = days[-1]
                earlier = (datetime.date.fromisoformat(day) - ONE_DAY).isoformat()
                base = tracked_with_appended(days)
                s = self.scene("VOID", base_doc=base)
                head = base + record(earlier, path_item(MOD_RS))
                ok, out = s.judge(self.wire_and_doc(s, head))
                self.assert_refused(ok, out, reason_line(
                    f"record dated {earlier} is before the previous record dated {day}; "
                    "record dates must not decrease", nth_line_no(
                        head, f"### Amendment {earlier}", head.split("\n").count(
                            f"### Amendment {earlier}"))))

    def test_9338_changed_first_record_is_refused_with_the_exact_reason(self):
        today = self.append_today()
        for count in APPEND_COUNTS:
            with self.subTest(appended=count):
                base = tracked_with_appended(append_run_days(today, count))
                s = self.scene("VOID", base_doc=base)
                head = base.replace(TRACKED_FIRST_RECORD, AMENDMENT_PREFIX + DAY, 1)
                ok, out = s.judge(self.wire_and_doc(s, head))
                self.assert_refused(ok, out, reason_line(
                    f"record 1 of the base ledger ({TRACKED_FIRST_RECORD}) is edited, reordered "
                    "or removed", line_no(base, TRACKED_FIRST_RECORD)))


class TrackedDocState9305(unittest.TestCase):
    """#9305 / #9304: the tracked doc's head-detector state is pinned and recorded as
    re-issue work; the rules file is reachable from the docs indexes."""

    def test_9305_tracked_scan_head_pinned(self):
        blob = (HARNESS_ROOT / CERT_REL).read_bytes()
        strict = cert.banner_scan(blob, capped=True, mode=cert.SCAN_STRICT)
        banner = cert.banner_scan(blob, capped=True, mode=cert.SCAN_HEAD)
        if strict.status == "LIVE":
            self.assertRegex(strict.bound, r"^[0-9a-f]{40}$")
            known = set(TRACKED_BINDS_LIKE_LINES) | set(TRACKED_STATUS_LIKE_LINES)
            unexpected = [(r, n) for r, n in banner.problems if n not in known]
            self.assertEqual(unexpected, [], f"unexpected SCAN_HEAD lines on LIVE doc: {unexpected}")
            return
        self.assertEqual((banner.status, banner.bound), TRACKED_SCAN_HEAD_PAIR)
        known = set(TRACKED_BINDS_LIKE_LINES) | set(TRACKED_STATUS_LIKE_LINES)
        unexpected = [(r, n) for r, n in banner.problems if n not in known]
        self.assertEqual(unexpected, [], f"unexpected SCAN_HEAD lines on VOID doc: {unexpected}")
        # X-5: monotone ratchet — never more than the 24 historical refusals on 23 distinct lines
        # (post-v1.0.0 GA resolved 3 of the 24, leaving 21 on 20 distinct lines, all in `known`).
        self.assertLessEqual(len(banner.problems), TRACKED_REFUSAL_COUNT)
        self.assertLessEqual(len({n for _reason, n in banner.problems}), TRACKED_REFUSAL_LINE_COUNT)

    def test_9305_rules_file_records_reissue_lines(self):
        text = (HARNESS_ROOT / RULES_REL).read_text(encoding="utf-8")
        self.assertIn(RULES_REISSUE_HEADING, text.split("\n"))
        section = text.split(RULES_REISSUE_HEADING, 1)[1].split("\n## ", 1)[0]
        for n in sorted(set(TRACKED_BINDS_LIKE_LINES + TRACKED_STATUS_LIKE_LINES)):
            self.assertIn(f"`:{n}`", section)
        self.assertIn(REFUSAL_COUNT_SENTENCE, " ".join(section.split()))
        changelog = (HARNESS_ROOT / "changelog.d" / "9303.fixed.md").read_text(encoding="utf-8")
        self.assertIn(REFUSAL_COUNT_SENTENCE, " ".join(changelog.split()))

    def test_9304_indexes_link_rules_file(self):
        for rel in DOCS_INDEXES:
            with self.subTest(index=rel):
                text = (HARNESS_ROOT / rel).read_text(encoding="utf-8")
                self.assertIn(RULES_FILE_NAME, text)


class DocRecordForm(unittest.TestCase):
    """I5 / F3: the doc states the record form the parser reads."""

    DOC = (HARNESS_ROOT / RULES_REL)

    def doc_text(self):
        return " ".join(self.DOC.read_text(encoding="utf-8").split())

    def test_doc_example_record_parses(self):
        import re
        found = re.search(r"Example record: `(### Amendment \d{4}-\d{2}-\d{2})`, a blank line, "
                          r"`(- id: [A-Z_]+)`, `(- path: [^`]+)`\.", self.doc_text())
        self.assertIsNotNone(found, "the doc carries no example record")
        parsed = cert.parse_ledger(with_ledger(head_doc(), record(
            found.group(1).split(" ")[-1], found.group(2), found.group(3))).encode("utf-8"), "head")
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0].lines, (found.group(1), found.group(2), found.group(3)))

    def test_doc_names_the_item_order_and_path_restriction(self):
        text = self.doc_text()
        self.assertIn(ITEM_ORDER, text)
        self.assertIn(PATH_RESTRICTION, text)


def require_commit(case, sha, what):
    """A real-range cell needs `sha` in this clone. Under CI the replay fetch must have brought
    it, so a missing commit is a failure there (#9303, #9593); outside CI the cell skips."""
    probe = subprocess.run(["git", "-C", str(HARNESS_ROOT), "cat-file", "-e", sha + "^{commit}"],
                           capture_output=True, timeout=GIT_TIMEOUT_S, check=False)
    if probe.returncode == 0:
        return
    if os.environ.get(CI_ENV):
        case.fail(f"{what} {sha} is not in this clone: the CI replay fetch must bring it ({REPLAY_FETCH_FLAG})")
    case.skipTest(f"{what} {sha} is not in this clone")


def replay_objects():
    """X-3: the commits the real-range cells read; CI fetches them like the corpus replay objects.
    RELEASE_SHA is D-3's base (#9593: the depth-2 unit-test job no longer deepens to it)."""
    return [CHAIN_TIP_9274, HEAD_9274_R3, RELEASE_SHA]


# #9593 (REVIEW-9684-security-r1 F2): the unit-test step moved to a depth-2 job, so the D-3
# real-range cell lost the release commit that the old classify base deepen brought along.
# A commit id no clone holds (all zero), and the two real-range cells with their messages.
MISSING_COMMIT_9593 = "0" * 40
REAL_RANGE_CELLS_9593 = (
    ("OptionBRegion", "test_d3_real_release_range_passes", "RELEASE_SHA",
     "release commit {sha} is not in this clone"),
    ("TrackedDocFrozenReason9303", "test_9303_real_range_9274_refused_as_frozen_region", "CHAIN_TIP_9274",
     "commit {sha} is not in this clone"),
)


class RealRangeReplay9593(unittest.TestCase):
    """Every real-range cell gets its commits from the CI replay fetch and fails, never skips,
    under CI=true when one is missing; outside CI it skips with the same reason."""

    def test_9593_release_commit_is_a_replay_object(self):
        self.assertIn(RELEASE_SHA, replay_objects())

    def _run_cell(self, cls_name, method, constant, ci):
        env = {k: v for k, v in os.environ.items() if k != CI_ENV}
        if ci:
            env[CI_ENV] = "true"
        result = unittest.TestResult()
        module = sys.modules[__name__]
        with unittest.mock.patch.dict(os.environ, env, clear=True), \
                unittest.mock.patch.object(module, constant, MISSING_COMMIT_9593):
            getattr(module, cls_name)(method).run(result)
        return result

    def test_9593_missing_real_range_commit_fails_under_ci(self):
        for cls_name, method, constant, reason in REAL_RANGE_CELLS_9593:
            with self.subTest(cell=method):
                result = self._run_cell(cls_name, method, constant, ci=True)
                self.assertEqual((len(result.failures), len(result.errors), len(result.skipped)), (1, 0, 0))
                self.assertIn(reason.format(sha=MISSING_COMMIT_9593) + ": the CI replay fetch must bring it ("
                              + REPLAY_FETCH_FLAG + ")", result.failures[0][1])

    def test_9593_missing_real_range_commit_skips_outside_ci(self):
        for cls_name, method, constant, reason in REAL_RANGE_CELLS_9593:
            with self.subTest(cell=method):
                result = self._run_cell(cls_name, method, constant, ci=False)
                self.assertEqual([r for _case, r in result.skipped], [reason.format(sha=MISSING_COMMIT_9593)])
                self.assertEqual((result.failures, result.errors), ([], []))


class ScanHeadInheritedProse(LedgerCase):
    """#6124 / cert re-issue: SCAN_HEAD excuses unchanged inherited base-blob lines once each
    (e.g. historical test names containing 'rebinds' or prose mentioning 'STATUS') while still
    refusing any newly added, edited, or duplicated decoy header line under STATUS=LIVE."""

    INHERITED_PROSE = (
        "| `exploit_set_rebinds_out_of_scope_victim_standard` | PASS |\n"
        "Historical note: prior STATUS: VOID record retained verbatim.\n"
    )

    def test_live_reissue_excuses_inherited_prose_once(self):
        s = self.scene("VOID", base_doc=lambda sc: head_doc("VOID") + self.INHERITED_PROSE)
        wire = s.commit(s.touch_wire(), "wire change")
        reissued = head_doc("LIVE", wire) + self.INHERITED_PROSE
        head = s.commit({CERT_REL: reissued}, "re-issue LIVE with inherited prose")
        ok, out = s.judge(head)
        self.assert_pass(ok, out, "cert doc re-issued/voided", f"banner LIVE bound to {wire}")

    def test_live_reissue_refuses_new_decoy_binds_line(self):
        s = self.scene("VOID", base_doc=lambda sc: head_doc("VOID") + self.INHERITED_PROSE)
        wire = s.commit(s.touch_wire(), "wire change")
        decoy = f"Binds: {wire}\n"
        reissued = head_doc("LIVE", wire) + self.INHERITED_PROSE + decoy
        head = s.commit({CERT_REL: reissued}, "re-issue LIVE with new decoy binds")
        ok, out = s.judge(head)
        self.assertFalse(ok, out)
        self.assertEqual(
            out.split("\n")[0],
            banner_line("a Binds-like line the strict grammar does not read", line_no(reissued, decoy.strip())),
            out,
        )
        self.assertIn("parsed: LIVE DUPLICATE", out)

    def test_live_reissue_refuses_duplicated_inherited_line(self):
        s = self.scene("VOID", base_doc=lambda sc: head_doc("VOID") + self.INHERITED_PROSE)
        wire = s.commit(s.touch_wire(), "wire change")
        reissued = head_doc("LIVE", wire) + self.INHERITED_PROSE + self.INHERITED_PROSE
        head = s.commit({CERT_REL: reissued}, "re-issue LIVE with duplicated inherited prose")
        ok, out = s.judge(head)
        self.assertFalse(ok, out)
        self.assertIn("a Binds-like line the strict grammar does not read", out.split("\n")[0], out)
        self.assertIn("parsed: DUPLICATE DUPLICATE", out)

    def test_live_reissue_with_ledger_excuses_inherited_i4_constructs(self):
        pre_i4 = (
            "> **§5.4(1) canonical status.** Retained verbatim.\n\n"
            + "\n".join(I4_FENCE) + "\n\n"
        )
        rec = record(DAY, path_item(MOD_RS))
        s = self.scene("VOID", base_doc=lambda sc: with_ledger(head_doc("VOID") + pre_i4, rec))
        wire = s.commit(s.touch_wire(), "wire change")
        reissued = with_ledger(head_doc("LIVE", wire) + pre_i4, rec)
        head = s.commit({CERT_REL: reissued}, "re-issue LIVE keeping ledger and inherited I4 prose")
        ok, out = s.judge(head)
        self.assert_pass(ok, out, "cert doc re-issued/voided", f"banner LIVE bound to {wire}")

    def test_live_reissue_with_ledger_refuses_new_i4_construct(self):
        pre_i4 = "> **§5.4(1) canonical status.** Retained verbatim.\n\n"
        rec = record(DAY, path_item(MOD_RS))
        s = self.scene("VOID", base_doc=lambda sc: with_ledger(head_doc("VOID") + pre_i4, rec))
        wire = s.commit(s.touch_wire(), "wire change")
        reissued = with_ledger(head_doc("LIVE", wire) + pre_i4 + "\n".join(I4_FENCE) + "\n\n", rec)
        head = s.commit({CERT_REL: reissued}, "re-issue LIVE adding new I4 fence")
        ok, out = s.judge(head)
        self.assertFalse(ok, out)
        self.assertIn("a fence body naming an amendment or a status above the ledger", out)


if __name__ == "__main__":
    if REPLAY_FETCH_FLAG in sys.argv[1:]:
        wa.out("\n".join(replay_objects()))
        sys.exit(0)
    unittest.main()
