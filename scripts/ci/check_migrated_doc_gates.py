#!/usr/bin/env python3
"""Fast stdlib-only gate running pure doc-drift checks migrated from Rust tests (#10749).

Replaces 8 pure text/JSON doc-drift Rust integration binaries with a <1s Python
c8-precheck gate while preserving 100% of their assertions verbatim (fail closed):

  1. changelog_no_duplicate_bullets_8583      (was tests/qual_changelog_no_duplicate_bullets.rs)
  2. identity_docs_pins_8504_8510             (was tests/identity_docs_pins_8504_8510.rs)
  3. epoch_contract_conformance_1853          (was tests/epoch_contract_conformance.rs)
  4. signed_rule_pack_template_1980           (was tests/signed_rule_pack_template_1980.rs)
  5. claude_md_vote_shape_8604                (was tests/claude_md_vote_shape_8604.rs)
  6. wake_hub_verifier_wording_7786           (was tests/wake_hub_verifier_wording_7786.rs)
  7. wake_sink_scope_wording_7790             (was tests/wake_sink_scope_wording_7790.rs)
  8. fit_docs_b_false_claims_4000_4009        (was tests/fit_docs_b_false_claims_4000_4009.rs)

Exit codes:
  0  all checks passed
  1  one or more doc-gate assertions failed
  2  unusable input (missing/unreadable/symlink-escaping file or bad CLI args)
"""
import argparse
import collections
import json
import os
import stat
import sys
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple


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


SIBLING_PROG = "check_migrated_doc_gates"
SIBLING_EXIT_LOAD_REFUSED = 3
WA_REQUIRED = ("err", "out")

try:
    wa = _load_sibling("workflow_annotation.py", "workflow_annotation")
    for wa_name in WA_REQUIRED:
        if not callable(getattr(wa, wa_name, None)):
            raise AttributeError("workflow_annotation.py lacks " + wa_name)
except (Exception, SystemExit) as exc:
    _sibling_refusal(SIBLING_PROG, "workflow_annotation.py", exc)
    sys.exit(SIBLING_EXIT_LOAD_REFUSED)

EXIT_OK = 0
EXIT_VIOLATION = 1
EXIT_UNUSABLE = 2
MAX_FILE_BYTES = 10_000_000

DEFAULT_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = "src"

# ---------------------------------------------------------------------------
# Constants: #8583 CHANGELOG duplicate bullets
# ---------------------------------------------------------------------------
CHANGELOG_REL = ("CHANGELOG.md",)
CHANGELOG_INITIAL_SECTION = "(before first release section)"
CHANGELOG_HEADER_PREFIX = "## "
CHANGELOG_BULLET_PREFIX = "- "
CHANGELOG_EXCERPT_LEN = 80

# ---------------------------------------------------------------------------
# Constants: #8504 / #8510 identity docs pins
# ---------------------------------------------------------------------------
ARCH_REF_REL = ("docs", "reference", "ARCHITECTURE_REFERENCE.md")
ADMIN_GUIDE_REL = ("docs", "ADMIN_GUIDE.md")
AGENT_ID_CELL = "| `AI_MEMORY_AGENT_ID` |"
AGENT_ID_CLASS = "config (override-authority)"
CLASS_COLUMN_INDEX = 6
SECRET_CLASS = "secret"
STALE_ATTESTATION = "not yet attested (issue #238)"

# ---------------------------------------------------------------------------
# Constants: #1853 epoch contract conformance
# ---------------------------------------------------------------------------
EPOCH_SCHEMA_REL = ("docs", "contracts", "epoch_manifest.schema.json")
EPOCH_RULED_FIELDS = (
    "epoch_seq",
    "prior_epoch_id",
    "policy_seq",
    "policy_digest_hex",
    "panel",
    "utility_weights",
    "created_at",
    "content_hash",
)
EPOCH_BANNED_FIELD_SUBSTRINGS = ("diversity", "decorrelat", "quorum", "attest", "distinct")

# ---------------------------------------------------------------------------
# Constants: #1980 signed rule-pack template
# ---------------------------------------------------------------------------
RULE_PACK_TEMPLATE_REL = ("docs", "governance", "refuse-by-default-rules.template.json")
RULE_PACK_VALID_KINDS = frozenset((
    "filesystem_write",
    "network_request",
    "process_spawn",
    "bash",
    "custom",
))
RULE_PACK_FORBIDDEN_REAL = ("/tmp", "/var/tmp", "cargo", "/usr", "/etc", "/home")
RULE_PACK_ILLUSTRATIVE = ("example", "invalid", "forbidden")

# ---------------------------------------------------------------------------
# Constants: #8604 CLAUDE.md crossroads vote shape
# ---------------------------------------------------------------------------
CLAUDE_MD_REL = ("CLAUDE.md",)
CROSSROADS_FIXTURE_REL = ("tests", "fixtures", "claude_md", "crossroads_section_8604.md")
CROSSROADS_FIXTURE_DISPLAY = "fixtures/claude_md/crossroads_section_8604.md"
CROSSROADS_SECTION_PREFIX = "## Crossroads decision protocol"
CROSSROADS_NEXT_HEADING_PREFIX = "## "
CROSSROADS_LABEL_LIVE = "live CLAUDE.md section"
CROSSROADS_LABEL_FIXTURE = "fixture"
CROSSROADS_CHANGED_SENTENCE = (
    "the CLAUDE.md crossroads section changed; a crossroads rule change "
    "needs the Rule-Change-Approved-By trailer and the updated fixture in the same commit"
)
CROSSROADS_DIFF_EXCERPT_WIDTH = 80
FENCE_MAX_INDENT = 3
FENCE_MIN_RUN = 3
FENCE_CHARS = frozenset(("`", "~"))
CLOSER_TAIL_CHARS = frozenset((" ", "\t", "\r", "\n"))
SHAPE_1X3 = "1x3"
AUDIT_CITATION = "3-agent vote (6def5ab6)"
THRESHOLD_PHRASE = "with a threshold"
SHAPE_SENTENCE = "exactly 3 concurrent"
SUPERSEDED_MARKERS = (
    "5 concurrent",
    "five concurrent",
    "5 agent vote (4d3ea1c5)",
    "5 adversarial agent",
    "five agent vote",
    "5 parallel",
    "five parallel",
    "5x1",
    "1x5",
    "5 x1",
    "1 x5",
)
ALLOWED_NON_ASCII = frozenset(("\u00a7", "\u2013", "\u2014", "\u2194", "\u2265"))
HTML_COMMENT_OPEN = "<!--"
ERR_OPEN_FENCE = "crossroads heading sits inside an open fenced code block"
ERR_COMMENT_OPENER = "HTML comment opener in the prefix is refused"
ERR_INDENTED_FENCE = "indented fence opener in the prefix is refused"
ERR_BARE_CR = "bare CR in the prefix is refused"
INDENTED_FENCE_MIN_INDENT = 1
TAG_FOLLOWERS = frozenset(("/", "!", "?"))
FORBIDDEN_ASCII = frozenset(("\\", "[", "]"))
MARKUP_CHARS = frozenset(("*", "_", "`"))
DASH_CHARS = frozenset(("-", "\u2013", "\u2014"))
CONTEXT_WINDOW_CHARS = 60
CROSSROADS_CONDITIONS = ("T1", "T2", "T3", "T4", "T5", "T6")

# ---------------------------------------------------------------------------
# Constants: #7786 wake-hub verifier wording
# ---------------------------------------------------------------------------
WAKE_HUB_STALE_CLAUSE = "lands in #3468"
WAKE_HUB_STALE_CLAUSE_LINKED = "lands in [#3468]"
WAKE_HUB_FALLBACK_VERIFIER = "DenyAllVerifier"
WAKE_HUB_LIB_MARKER = "Identity verification is a trait boundary"
WAKE_HUB_HUBDEPS_MARKER = "Both default to the"
WAKE_HUB_MOD_REL = ("crates", "ai-memory-engine", SRC_DIR, "wake_hub", "mod.rs")
WAKE_HUB_SITES = (
    (SRC_DIR, "lib.rs"),
    WAKE_HUB_MOD_REL,
    ARCH_REF_REL,
)

# ---------------------------------------------------------------------------
# Constants: #7790 wake-sink scope wording
# ---------------------------------------------------------------------------
WAKE_SINK_STALE_CLAUSE = "until #3505"
WAKE_SINK_STALE_CLAUSE_LINKED = "until [#3505]"
WAKE_SINK_OWN_INBOX_SENTENCE = (
    "the recipient's own inbox, which the delegation verifier (#3468) always grants; "
    "the namespace topics #3505 added are never used by the sink."
)
WAKE_SINK_MOD_REL = ("crates", "ai-memory-engine", SRC_DIR, "wake_sink", "mod.rs")
WAKE_SINK_SITES = (
    ARCH_REF_REL,
    WAKE_SINK_MOD_REL,
    ("crates", "ai-memory-engine", SRC_DIR, "wake_sink", "uds.rs"),
)

# ---------------------------------------------------------------------------
# Constants: #4000 / #4006 / #9017 FIT docs-B false claims
# ---------------------------------------------------------------------------
CLI_REFERENCE_REL = ("docs", "CLI_REFERENCE.md")
DOCS_SECURITY_REL = ("docs", "SECURITY.md")
AUDIT_TRAIL_DOC_REL = ("docs", "security", "audit-trail-coverage.md")
HONEST_LIMITATIONS_REL = ("docs", "compliance", "honest-limitations.md")
NSA_CSI_DOC_REL = ("docs", "compliance", "nsa-csi-mcp-security-mapping.md")
DEFAULT_CLAIM_DOCS = (DOCS_SECURITY_REL, CLI_REFERENCE_REL)
FALSE_DEFAULT_CLAIM_FORMS = (
    "authentication is on by default",
    "trusts no one by default",
    "api key + mtls gate inbound",
    "is refused on every host",
    "falls back to plain http",
    "without a restart",
    "a peer without an authorised cert can't even open a tcp connection",
    "trusts peers on the mtls allowlist",
    "accept any client",
    "accept any peer",
    "can read and write",
    "required on loopback",
)
SECURITY_MD_DEFAULT_SENTENCES = (
    "`resolve_tls_material` in `bootstrap_serve` (then `tls_bind_guard`)",
    "with neither flag a singleton serves the local-CA material it generates and renews, or "
    "operator material installed by `ai-memory tls import`",
    "then restart `serve` (#4006): operator material is read once at boot",
    "Only the local-CA material of a singleton is renewed by the daemon itself",
    "`serve` binds `127.0.0.1` by default and demands an API key only when top-level `api_key` "
    "is set in `config.toml`; nothing sets one by default.",
    "a keyless bind to a loopback address serves, and the boot logs these two WARN lines (verbatim):",
    "a keyless bind to a non-loopback address is refused at boot",
    "with `AI_MEMORY_REQUIRE_API_KEY=1` a keyless bind is refused on every address, loopback "
    "included",
    "client certificates apply only when `--mtls-allowlist` is passed",
    "on the default configuration an unauthenticated local client can read: "
    "`GET /api/v1/memories` answers 200 with no header at all.",
    "a local client that names an agent in the self-asserted `X-Agent-Id` header can also "
    "link and delete that agent's memories (`POST /api/v1/links` 201, "
    "`DELETE /api/v1/memories/{id}` 200)",
    "An unsigned `POST /api/v1/memories` is refused `403 ATTESTATION_FAILED`",
    "attestation and enrollment are not authentication; the default-on API key is #2046",
    "by default `/api/v1/sync/push` and `/api/v1/sync/since` refuse a peer that is not "
    "enrolled (`401 peer_not_enrolled`, #1789; `AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS=1` "
    "lifts that gate)",
    "With `--mtls-allowlist` set, the TLS handshake also refuses a client without an "
    "allowlisted certificate; without it the TLS transport requests no client certificate",
    "When `api_key` is set, every HTTP endpoint except `/api/v1/health` enforces the key",
)
CLI_REFERENCE_DEFAULT_SENTENCES = (
    "Without `api_key` the daemon authenticates no HTTP request: a keyless loopback bind serves "
    "and logs a WARN, a keyless non-loopback bind is refused at boot (exit 75), and "
    "`AI_MEMORY_REQUIRE_API_KEY=1` refuses a keyless bind on every address.",
    "On a declared non-singleton shape (`[deployment] shape` = team / production / federated / "
    "hive, per #3700)",
    "the TLS handshake fails for a client without an allowlisted certificate; the gate is the "
    "handshake, not TCP accept",
    "a non-loopback bind also needs top-level `api_key` in `config.toml` (without it `serve` "
    "exits 75)",
    "--peers https://peer-a:9077,https://peer-b:9077",
    "Without it no client certificate is requested and `serve` logs a WARN; the sync "
    "endpoints still refuse a peer that is not enrolled (#1789)",
    "The default-on API key is #2046",
)
STEM_SUFFIXES = ("ing", "ed", "es", "s", "e")
STEM_MIN_LEN = 3


def _rust_lines(text: str) -> List[str]:
    """Mirror Rust ``str::lines()``: split strictly on LF and strip one trailing CR only from LF-terminated lines."""
    if not text:
        return []
    parts = text.split("\n")
    if text.endswith("\n"):
        parts.pop()
        return [p[:-1] if p.endswith("\r") else p for p in parts]
    return [p[:-1] if p.endswith("\r") else p for p in parts[:-1]] + [parts[-1]]


def _reject_duplicate_json_keys(pairs: List[Tuple[str, object]]) -> Dict[str, object]:
    """json.loads object_pairs_hook that fails closed on duplicate JSON keys."""
    obj: Dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key {key!r}")
        obj[key] = value
    return obj


class UnusableInputError(Exception):
    """Missing, unreadable, oversized, or symlink-escaping repository file (exit 2)."""


class GateFailure(Exception):
    """Doc-drift assertion failed (exit 1)."""


def _rel_display(parts: Sequence[str]) -> str:
    return "/".join(parts)


def read_regular_text(root: Path, parts: Sequence[str]) -> str:
    """Read a regular UTF-8 file under ``root`` without following symlinks, preserving exact newlines."""
    root_real = os.path.realpath(str(root))
    current = Path(root_real)
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise UnusableInputError(f"refused symlink at {_rel_display(parts)}")
    target_real = os.path.realpath(str(current))
    try:
        inside = os.path.commonpath([root_real, target_real]) == root_real
    except ValueError:
        inside = False
    if not inside:
        raise UnusableInputError(f"path escapes repo root: {_rel_display(parts)}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(target_real, flags)
    except OSError as exc:
        raise UnusableInputError(f"cannot read {_rel_display(parts)}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise UnusableInputError(f"not a regular file: {_rel_display(parts)}")
        if st.st_size > MAX_FILE_BYTES:
            raise UnusableInputError(f"file exceeds {MAX_FILE_BYTES} bytes: {_rel_display(parts)}")
        chunks: List[bytes] = []
        total_read = 0
        while total_read <= MAX_FILE_BYTES:
            chunk = os.read(fd, min(65536, MAX_FILE_BYTES + 1 - total_read))
            if not chunk:
                break
            chunks.append(chunk)
            total_read += len(chunk)
        raw = b"".join(chunks)
    except OSError as exc:
        raise UnusableInputError(f"cannot read {_rel_display(parts)}: {exc}") from exc
    finally:
        os.close(fd)
    if len(raw) > MAX_FILE_BYTES:
        raise UnusableInputError(f"file exceeds {MAX_FILE_BYTES} bytes: {_rel_display(parts)}")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UnusableInputError(f"invalid UTF-8 in {_rel_display(parts)}: {exc}") from exc


def read_regular_json(root: Path, parts: Sequence[str]) -> object:
    text = read_regular_text(root, parts)
    try:
        return json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
    except ValueError as exc:
        raise GateFailure(f"{_rel_display(parts)}: invalid JSON: {exc}") from exc


# ===========================================================================
# 1. CHANGELOG.md no duplicate bullets per release section (#8583)
# ===========================================================================
def check_changelog_no_duplicate_bullets_8583(root: Path) -> None:
    text = read_regular_text(root, CHANGELOG_REL)
    section = CHANGELOG_INITIAL_SECTION
    seen: Dict[Tuple[str, str], List[int]] = collections.defaultdict(list)
    for idx, line in enumerate(_rust_lines(text), 1):
        if line.startswith(CHANGELOG_HEADER_PREFIX):
            section = line[:CHANGELOG_EXCERPT_LEN]
            continue
        trimmed = line.strip()
        if trimmed.startswith(CHANGELOG_BULLET_PREFIX):
            seen[(section, trimmed)].append(idx)
    dups = [
        f"[{sec}] {bullet[:CHANGELOG_EXCERPT_LEN]} (lines {lines!r})"
        for (sec, bullet), lines in sorted(seen.items())
        if len(lines) > 1
    ]
    if dups:
        raise GateFailure(
            f"CHANGELOG.md has {len(dups)} duplicated bullet(s) inside one release section (#8583):\n"
            + "\n".join(dups)
        )


# ===========================================================================
# 2. Identity docs pins (#8504 / #8510)
# ===========================================================================
def check_identity_docs_pins_8504_8510(root: Path) -> None:
    arch_text = read_regular_text(root, ARCH_REF_REL)
    arch_name = _rel_display(ARCH_REF_REL)
    rows = [(idx, line) for idx, line in enumerate(_rust_lines(arch_text), 1) if AGENT_ID_CELL in line]
    if not rows:
        raise GateFailure(f"{arch_name}: missing {AGENT_ID_CELL} row")
    if len(rows) > 1:
        raise GateFailure(f"{arch_name}:{rows[0][0]}: duplicate {AGENT_ID_CELL} row: {rows[0][1]}")
    line_no, row = rows[0]
    cols = row.split("|")
    col_val = cols[CLASS_COLUMN_INDEX].strip() if len(cols) > CLASS_COLUMN_INDEX else None
    if col_val != AGENT_ID_CLASS:
        raise GateFailure(f"{arch_name}:{line_no}: expected {AGENT_ID_CLASS!r}, got {col_val!r}: {row}")
    if SECRET_CLASS in row:
        raise GateFailure(f"{arch_name}:{line_no}: agent attribution is echoed (contains {SECRET_CLASS!r}): {row}")

    admin_text = read_regular_text(root, ADMIN_GUIDE_REL)
    admin_name = _rel_display(ADMIN_GUIDE_REL)
    for idx, line in enumerate(_rust_lines(admin_text), 1):
        if STALE_ATTESTATION in line:
            raise GateFailure(f"{admin_name}:{idx}: obsolete federation claim: {line}")


# ===========================================================================
# 3. Epoch manifest schema conformance (#1853)
# ===========================================================================
def check_epoch_contract_conformance_1853(root: Path) -> None:
    schema = read_regular_json(root, EPOCH_SCHEMA_REL)
    if not isinstance(schema, dict):
        raise GateFailure("epoch manifest schema root must be a JSON object")
    props = schema.get("properties")
    if not isinstance(props, dict):
        raise GateFailure("epoch manifest schema must have a properties object")
    for field in EPOCH_RULED_FIELDS:
        if field not in props:
            raise GateFailure(f"epoch manifest schema must declare `{field}`")
    if schema.get("additionalProperties") is not False:
        raise GateFailure("epoch manifest schema top-level additionalProperties must be false")
    for name in props:
        lower = name.lower()
        for banned in EPOCH_BANNED_FIELD_SUBSTRINGS:
            if banned in lower:
                raise GateFailure(f"epoch manifest schema must not carry a `{banned}`-like field (found `{name}`)")
    uw = props.get("utility_weights")
    uw_props = uw.get("properties") if isinstance(uw, dict) else None
    frozen = uw_props.get("frozen_within_epoch") if isinstance(uw_props, dict) else None
    if not isinstance(frozen, dict) or frozen.get("const") is not True:
        raise GateFailure("epoch manifest schema utility_weights.frozen_within_epoch.const must be pinned true")


# ===========================================================================
# 4. Signed rule-pack template guard (#1980)
# ===========================================================================
def check_signed_rule_pack_template_1980(root: Path) -> None:
    tmpl = read_regular_json(root, RULE_PACK_TEMPLATE_REL)
    if not isinstance(tmpl, dict):
        raise GateFailure("rule-pack template root must be a JSON object")
    rules = tmpl.get("rules")
    if not isinstance(rules, list) or not rules:
        raise GateFailure("rule-pack template must ship a non-empty rules array")
    for rule in rules:
        if not isinstance(rule, dict):
            raise GateFailure("rule-pack template entry must be a JSON object")
        rule_id = rule.get("id")
        if not isinstance(rule_id, str):
            raise GateFailure("rule-pack template rule missing string id")
        if rule.get("enabled") is not False:
            raise GateFailure(f"rule {rule_id} must ship DISABLED (enabled: false)")
        if "signature" in rule:
            raise GateFailure(f"rule {rule_id} must ship UNSIGNED (no signature field)")
        kind = rule.get("kind")
        if not isinstance(kind, str) or kind not in RULE_PACK_VALID_KINDS:
            raise GateFailure(f"rule {rule_id}: unknown kind {kind!r}")
        matcher = rule.get("matcher")
        if not isinstance(matcher, dict) or not matcher:
            raise GateFailure(f"rule {rule_id}: matcher must be a non-empty JSON object")
        if not isinstance(rule.get("severity"), str):
            raise GateFailure(f"rule {rule_id}: severity must be a string")
        matcher_str = json.dumps(matcher, separators=(",", ":"))
        for real in RULE_PACK_FORBIDDEN_REAL:
            if real in matcher_str:
                raise GateFailure(
                    f"rule {rule_id}: matcher {matcher_str} names a real path/binary ({real})"
                )
        if not any(tok in matcher_str for tok in RULE_PACK_ILLUSTRATIVE):
            raise GateFailure(
                f"rule {rule_id}: matcher {matcher_str} must be visibly illustrative "
                "(contain example/invalid/forbidden)"
            )
        reason = rule.get("reason")
        if not isinstance(reason, str) or "EXAMPLE" not in reason.upper():
            raise GateFailure(f"rule {rule_id}: reason must mark it as an EXAMPLE to replace; got {reason!r}")


# ===========================================================================
# 5. CLAUDE.md crossroads vote shape (#8604)
# ===========================================================================
def _split_inclusive_lf(text: str) -> List[str]:
    """Mirror Rust ``str::split_inclusive('\\n')`` (splits ONLY on LF, never on bare CR)."""
    if not text:
        return []
    out: List[str] = []
    start = 0
    while True:
        idx = text.find("\n", start)
        if idx < 0:
            if start < len(text):
                out.append(text[start:])
            break
        out.append(text[start:idx + 1])
        start = idx + 1
    return out


def fence_run(line: str) -> Optional[Tuple[str, int, str]]:
    indent = 0
    while indent < len(line) and line[indent] == " ":
        indent += 1
    if indent > FENCE_MAX_INDENT:
        return None
    body = line[indent:]
    if not body or body[0] not in FENCE_CHARS:
        return None
    first = body[0]
    run = 0
    while run < len(body) and body[run] == first:
        run += 1
    if run < FENCE_MIN_RUN:
        return None
    tail = body[run:]
    if first == "`" and "`" in tail:
        return None
    return (first, run, tail)


def closes_fence(open_ch: str, open_run: int, line: str) -> bool:
    found = fence_run(line)
    if found is None:
        return False
    ch, run, tail = found
    return ch == open_ch and run >= open_run and all(c in CLOSER_TAIL_CHARS for c in tail)


def assert_heading_not_wrapped(before: str) -> None:
    for idx, ch in enumerate(before):
        if ch == "\r" and (idx + 1 >= len(before) or before[idx + 1] != "\n"):
            raise GateFailure(ERR_BARE_CR)
    open_fence: Optional[Tuple[str, int]] = None
    for line in _split_inclusive_lf(before):
        if open_fence is not None:
            if closes_fence(open_fence[0], open_fence[1], line):
                open_fence = None
            continue
        if HTML_COMMENT_OPEN in line:
            raise GateFailure(ERR_COMMENT_OPENER)
        found = fence_run(line)
        if found is not None:
            indent = 0
            while indent < len(line) and line[indent] == " ":
                indent += 1
            if indent >= INDENTED_FENCE_MIN_INDENT:
                raise GateFailure(ERR_INDENTED_FENCE)
            open_fence = (found[0], found[1])
    if open_fence is not None:
        raise GateFailure(ERR_OPEN_FENCE)


def crossroads_section(text: str) -> str:
    # ASCII lowercase only so character offsets match verbatim text (mirrors Rust to_ascii_lowercase).
    lowered = "".join(c.lower() if "A" <= c <= "Z" else c for c in text)
    prefix = CROSSROADS_SECTION_PREFIX.lower()
    count = lowered.count(prefix)
    if count != 1:
        raise GateFailure(
            f"CLAUDE.md must hold exactly one `{CROSSROADS_SECTION_PREFIX}` section (case-insensitive), found {count}"
        )
    start = lowered.find(prefix)
    if start != 0 and lowered[start - 1] != "\n":
        raise GateFailure(f"crossroads heading not found at a line start: `{CROSSROADS_SECTION_PREFIX}`")
    assert_heading_not_wrapped(text[:start])
    rest = text[start:]
    open_fence: Optional[Tuple[str, int]] = None
    offset = 0
    for index, line in enumerate(_split_inclusive_lf(rest)):
        if open_fence is not None:
            if closes_fence(open_fence[0], open_fence[1], line):
                open_fence = None
        else:
            found = fence_run(line)
            if found is not None:
                open_fence = (found[0], found[1])
            elif index > 0 and line.startswith(CROSSROADS_NEXT_HEADING_PREFIX):
                return rest[:offset - 1]
        offset += len(line)
    return rest


def normalised_for_marker_scan(section: str) -> str:
    chars = []
    for c in section.lower():
        if c in MARKUP_CHARS:
            continue
        chars.append(" " if c in DASH_CHARS else c)
    return " ".join("".join(chars).split())


def _is_ascii_alnum(ch: str) -> bool:
    return ("0" <= ch <= "9") or ("A" <= ch <= "Z") or ("a" <= ch <= "z")


def _is_ascii_alpha(ch: str) -> bool:
    return ("A" <= ch <= "Z") or ("a" <= ch <= "z")


def _is_ascii_digit(ch: str) -> bool:
    return "0" <= ch <= "9"


def is_bounded_hit(text: str, at: int, marker: str) -> bool:
    before_ok = at == 0 or not _is_ascii_alnum(text[at - 1])
    ends_digit = bool(marker) and _is_ascii_digit(marker[-1])
    after_pos = at + len(marker)
    after_ok = (not ends_digit) or after_pos >= len(text) or not _is_ascii_alnum(text[after_pos])
    return before_ok and after_ok


def find_html_entity(text: str) -> Optional[int]:
    n = len(text)
    for at, ch in enumerate(text):
        if ch != "&" or at + 1 >= n:
            continue
        head = text[at + 1]
        if head != "#" and not _is_ascii_alpha(head):
            continue
        pos = at + 2
        run = 0
        while pos < n and _is_ascii_alnum(text[pos]):
            pos += 1
            run += 1
        numeric_ok = head != "#" or run > 0
        if numeric_ok and pos < n and text[pos] == ";":
            return at
    return None


def find_html_tag(text: str) -> Optional[int]:
    n = len(text)
    for at, ch in enumerate(text):
        if ch == "<" and at + 1 < n:
            nxt = text[at + 1]
            if _is_ascii_alpha(nxt) or nxt in TAG_FOLLOWERS:
                return at
    return None


def _context_around(text: str, at: int, width: int) -> str:
    lo = max(0, at - CONTEXT_WINDOW_CHARS)
    hi = min(len(text), at + width + CONTEXT_WINDOW_CHARS)
    return text[lo:hi]


def assert_clean_characters(label: str, section: str) -> None:
    for at, ch in enumerate(section):
        code = ord(ch)
        if not (code < 0x80 or ch in ALLOWED_NON_ASCII):
            raise GateFailure(
                f"{label}: non-allowlisted U+{code:04X} at char {at} "
                f"(extend ALLOWED_NON_ASCII to admit it): ...{_context_around(section, at, 1)}..."
            )
        if (code < 0x20 or code == 0x7F) and ch != "\n":
            raise GateFailure(
                f"{label}: ASCII control U+{code:04X} at char {at}: ...{_context_around(section, at, 1)}..."
            )
        if ch in FORBIDDEN_ASCII:
            raise GateFailure(
                f"{label}: forbidden character {ch!r} at char {at}: ...{_context_around(section, at, 1)}..."
            )
    at = section.find(HTML_COMMENT_OPEN)
    if at >= 0:
        raise GateFailure(f"{label}: HTML comment at char {at}: ...{_context_around(section, at, len(HTML_COMMENT_OPEN))}...")
    tag_at = find_html_tag(section)
    if tag_at is not None:
        raise GateFailure(f"{label}: HTML tag at char {tag_at}: ...{_context_around(section, tag_at, 2)}...")
    ent_at = find_html_entity(section)
    if ent_at is not None:
        raise GateFailure(f"{label}: HTML entity at char {ent_at}: ...{_context_around(section, ent_at, 1)}...")


def check_crossroads_section_semantics(label: str, section: str) -> None:
    heading = section.split("\n", 1)[0]
    for marker in (SHAPE_1X3, AUDIT_CITATION):
        if marker not in section:
            raise GateFailure(f"{label}: crossroads section must contain `{marker}`")
    if THRESHOLD_PHRASE not in heading:
        raise GateFailure(f"{label}: crossroads heading must contain `{THRESHOLD_PHRASE}`: {heading}")
    for condition in CROSSROADS_CONDITIONS:
        if condition not in section:
            raise GateFailure(f"{label}: crossroads section must list trigger condition `{condition}`")
    assert_clean_characters(label, section)
    norm = normalised_for_marker_scan(section)
    if SHAPE_SENTENCE not in norm:
        raise GateFailure(f"{label}: crossroads section must state `{SHAPE_SENTENCE}`")
    for marker in SUPERSEDED_MARKERS:
        start = 0
        while True:
            at = norm.find(marker, start)
            if at < 0:
                break
            if is_bounded_hit(norm, at, marker):
                raise GateFailure(
                    f"{label}: crossroads section prescribes superseded `{marker}`: "
                    f"...{_context_around(norm, at, len(marker))}..."
                )
            start = at + 1


def assert_matches_crossroads_fixture(actual: str, expected: str) -> None:
    if actual == expected:
        return
    a_bytes = actual.encode("utf-8")
    e_bytes = expected.encode("utf-8")
    diff_at = next((i for i, (a, e) in enumerate(zip(a_bytes, e_bytes)) if a != e), min(len(a_bytes), len(e_bytes)))
    line = 1 + a_bytes[:diff_at].count(b"\n")
    a_excerpt = a_bytes[max(0, diff_at - CROSSROADS_DIFF_EXCERPT_WIDTH):diff_at + CROSSROADS_DIFF_EXCERPT_WIDTH].decode("utf-8", errors="replace")
    e_excerpt = e_bytes[max(0, diff_at - CROSSROADS_DIFF_EXCERPT_WIDTH):diff_at + CROSSROADS_DIFF_EXCERPT_WIDTH].decode("utf-8", errors="replace")
    raise GateFailure(
        f"first differing byte {diff_at} (line {line} of the section) against {CROSSROADS_FIXTURE_DISPLAY}:\n"
        f"live    : {a_excerpt!r}\nfixture : {e_excerpt!r}\n{CROSSROADS_CHANGED_SENTENCE}"
    )


def check_claude_md_vote_shape_8604(root: Path) -> None:
    live_text = read_regular_text(root, CLAUDE_MD_REL)
    fixture_text = read_regular_text(root, CROSSROADS_FIXTURE_REL)
    section = crossroads_section(live_text)
    assert_matches_crossroads_fixture(section, fixture_text)
    check_crossroads_section_semantics(CROSSROADS_LABEL_FIXTURE, fixture_text)
    check_crossroads_section_semantics(CROSSROADS_LABEL_LIVE, section)


# ===========================================================================
# 6. Wake-hub verifier wording (#7786)
# ===========================================================================
def _paragraph_after(text: str, marker: str) -> str:
    at = text.find(marker)
    if at < 0:
        raise GateFailure(f"marker {marker!r} missing")
    parts: List[str] = []
    for line in _rust_lines(text[at:]):
        body = line.lstrip("/").strip()
        if not body or (parts and line.lstrip().startswith("#[")):
            break
        parts.append(body)
        if body.endswith("."):
            break
    return " ".join(parts) + (" " if parts else "")


def check_wake_hub_verifier_wording_7786(root: Path) -> None:
    for site in WAKE_HUB_SITES:
        rel = _rel_display(site)
        text = read_regular_text(root, site)
        if WAKE_HUB_STALE_CLAUSE in text:
            raise GateFailure(f"{rel} still contains the stale clause {WAKE_HUB_STALE_CLAUSE!r}")
        collapsed_tokens: List[str] = []
        for line in _rust_lines(text):
            collapsed_tokens.extend(line.lstrip().lstrip("/").lstrip("!").split())
        collapsed = " ".join(collapsed_tokens).replace("[ ", "[").replace(" ]", "]")
        for stale in (WAKE_HUB_STALE_CLAUSE, WAKE_HUB_STALE_CLAUSE_LINKED):
            if stale in collapsed:
                raise GateFailure(f"{rel} still contains the line-broken stale clause {stale!r}")

    lib_para = _paragraph_after(read_regular_text(root, (SRC_DIR, "lib.rs")), WAKE_HUB_LIB_MARKER)
    for tok in (WAKE_HUB_FALLBACK_VERIFIER, "scoped", "fallback"):
        if tok not in lib_para:
            raise GateFailure(f"lib.rs wake_hub doc missing {tok!r}: {lib_para}")

    hubdeps_para = _paragraph_after(read_regular_text(root, WAKE_HUB_MOD_REL), WAKE_HUB_HUBDEPS_MARKER)
    for tok in (WAKE_HUB_FALLBACK_VERIFIER, "scoped", "fallback"):
        if tok not in hubdeps_para:
            raise GateFailure(f"HubDeps doc missing {tok!r}: {hubdeps_para}")


# ===========================================================================
# 7. Wake-sink scope wording (#7790)
# ===========================================================================
def _collapse_comment_text(text: str) -> str:
    tokens: List[str] = []
    for line in _rust_lines(text):
        stripped = line.lstrip()
        for prefix in ("//!", "///", "//"):
            if stripped.startswith(prefix):
                stripped = stripped[len(prefix):]
                break
        tokens.extend(stripped.split())
    return " ".join(tokens).replace("[ ", "[").replace(" ]", "]")


def check_wake_sink_scope_wording_7790(root: Path) -> None:
    for site in WAKE_SINK_SITES:
        rel = _rel_display(site)
        collapsed = _collapse_comment_text(read_regular_text(root, site))
        for stale in (WAKE_SINK_STALE_CLAUSE, WAKE_SINK_STALE_CLAUSE_LINKED):
            if stale in collapsed:
                raise GateFailure(f"{rel} still contains the stale clause {stale!r}")

    mod_collapsed = _collapse_comment_text(read_regular_text(root, WAKE_SINK_MOD_REL))
    if WAKE_SINK_OWN_INBOX_SENTENCE not in mod_collapsed:
        raise GateFailure(
            f"wake_sink/mod.rs lacks the own-inbox sentence {WAKE_SINK_OWN_INBOX_SENTENCE!r}"
        )


# ===========================================================================
# 8. FIT docs-B false claims (#4000 / #4006 / #9017)
# ===========================================================================
def _flat_text(text: str) -> str:
    return " ".join(text.split())


def stemmed_words(text: str) -> List[str]:
    """Mirror Rust stemmed_words: split on non-alnum, lowercase, strip first matching suffix keeping >= 3 chars."""
    # Note: Rust str::split(|c: char| !c.is_alphanumeric()) treats '_' as a separator too.
    words: List[str] = []
    cur: List[str] = []
    for ch in text.lower():
        if ch.isalnum():
            cur.append(ch)
        elif cur:
            words.append("".join(cur))
            cur = []
    if cur:
        words.append("".join(cur))
    out: List[str] = []
    for word in words:
        stemmed = word
        for suffix in STEM_SUFFIXES:
            if word.endswith(suffix) and len(word) - len(suffix) >= STEM_MIN_LEN:
                stemmed = word[:-len(suffix)]
                break
        out.append(stemmed)
    return out


_STEMMED_FALSE_FORMS: Tuple[Tuple[str, Tuple[str, ...]], ...] = tuple(
    (form, tuple(stemmed_words(form))) for form in FALSE_DEFAULT_CLAIM_FORMS
)


def false_claim_form(text: str) -> Optional[str]:
    """Return the first matching false default claim form id in ``text``, or None."""
    words = stemmed_words(text)
    n = len(words)
    for form, needle in _STEMMED_FALSE_FORMS:
        k = len(needle)
        if k == 0 or k > n:
            continue
        first = needle[0]
        needle_list = list(needle)
        for i in range(n - k + 1):
            if words[i] == first and words[i:i + k] == needle_list:
                return form
    return None


def _assert_present(root: Path, parts: Sequence[str], needle: str, issue: str, cache: Dict[Tuple[str, ...], str]) -> None:
    key = tuple(parts)
    if key not in cache:
        cache[key] = _flat_text(read_regular_text(root, parts))
    flat_needle = _flat_text(needle)
    if flat_needle not in cache[key]:
        raise GateFailure(f"{issue}: {_rel_display(parts)} must contain {flat_needle!r}")


def _assert_absent(root: Path, parts: Sequence[str], needle: str, issue: str, cache: Dict[Tuple[str, ...], str]) -> None:
    key = tuple(parts)
    if key not in cache:
        cache[key] = _flat_text(read_regular_text(root, parts))
    flat_needle = _flat_text(needle)
    if flat_needle in cache[key]:
        raise GateFailure(f"{issue}: {_rel_display(parts)} must not contain {flat_needle!r}")


def check_fit_docs_b_false_claims_4000_4009(root: Path) -> None:
    cache: Dict[Tuple[str, ...], str] = {}

    # #4006
    tls_rs = (SRC_DIR, "cli", "tls.rs")
    for verb in ("Init {", "Import {", "Status,"):
        _assert_present(root, tls_rs, verb, "#4006", cache)
    _assert_absent(root, CLI_REFERENCE_REL, "init|import|renew` and `ai-memory db check-tls` verbs are v1.0.1", "#4006", cache)
    _assert_absent(root, DOCS_SECURITY_REL, "init|import|renew` and `ai-memory db check-tls` verbs", "#4006", cache)
    _assert_absent(root, DOCS_SECURITY_REL, "an `ai-memory tls import` verb is #3709 item 2, v1.0.1", "#4006", cache)
    for rel in (CLI_REFERENCE_REL, DOCS_SECURITY_REL):
        _assert_present(root, rel, "v1.0.0 ships `ai-memory tls init`, `tls import`, and `tls status`", "#4006", cache)
    _assert_absent(root, (SRC_DIR, "daemon_runtime.rs"), "flags = plain HTTP", "#4006", cache)
    _assert_absent(root, (SRC_DIR, "daemon_runtime", "cli_subargs.rs"), "flags = plain HTTP", "#4006", cache)

    # #9017
    for sentence in SECURITY_MD_DEFAULT_SENTENCES:
        _assert_present(root, DOCS_SECURITY_REL, sentence, "#9017", cache)
    for sentence in CLI_REFERENCE_DEFAULT_SENTENCES:
        _assert_present(root, CLI_REFERENCE_REL, sentence, "#9017", cache)
    _assert_absent(root, DOCS_SECURITY_REL, "a bind without `--tls-cert` + `--tls-key` is REFUSED on every host", "#9017", cache)
    _assert_absent(root, CLI_REFERENCE_REL, "On a FLEET-shaped deployment (production / federated / hive", "#9017", cache)
    _assert_absent(root, CLI_REFERENCE_REL, "Axum-based HTTP daemon", "#9017", cache)
    for rel in DEFAULT_CLAIM_DOCS:
        found = false_claim_form(cache[tuple(rel)])
        if found is not None:
            raise GateFailure(f"#9017: {_rel_display(rel)} carries the false default claim form {found!r}")

    # #4000
    real_root = Path(os.path.realpath(str(root)))
    storage_dirs = [
        real_root / rel
        for rel in (Path(SRC_DIR) / "storage", Path("crates") / "ai-memory-store-sqlite" / SRC_DIR / "storage")
        if (real_root / rel).is_dir()
    ]
    if not storage_dirs:
        raise UnusableInputError("storage source directory missing")
    storage_rs = sorted(
        p
        for d in storage_dirs
        for p in d.rglob("*.rs")
        if p.is_file() and not p.is_symlink()
    )
    if not storage_rs:
        raise UnusableInputError("storage source directory holds zero .rs files")
    link_audit_warn = _flat_text("failed to append memory_link.created audit row")
    has_anchor = False
    for path in storage_rs:
        rel_parts = path.relative_to(Path(os.path.realpath(str(root)))).parts
        if link_audit_warn in _flat_text(read_regular_text(root, rel_parts)):
            has_anchor = True
            break
    if not has_anchor:
        raise GateFailure(f"#4000: storage sources must contain {link_audit_warn!r}")
    _assert_absent(root, AUDIT_TRAIL_DOC_REL, "none for the success leg", "#4000", cache)
    _assert_absent(root, AUDIT_TRAIL_DOC_REL, "**All memory writes** via `signed_events.append`", "#4000", cache)
    _assert_present(
        root,
        AUDIT_TRAIL_DOC_REL,
        "SQLite link creation can succeed without an audit row when its best-effort append fails",
        "#4000",
        cache,
    )
    _assert_present(
        root,
        AUDIT_TRAIL_DOC_REL,
        "does not guarantee a row for every successful state change",
        "#4000",
        cache,
    )
    _assert_absent(root, HONEST_LIMITATIONS_REL, "Every state-changing operation appends to `signed_events`", "#4000", cache)
    _assert_present(
        root,
        HONEST_LIMITATIONS_REL,
        "does not guarantee a row for every successful state change: SQLite link creation retains the link and reports success if its best-effort audit append fails",
        "#4000",
        cache,
    )
    _assert_absent(root, NSA_CSI_DOC_REL, "every recall writes a `recall_observations` row", "#4000", cache)
    _assert_present(
        root,
        NSA_CSI_DOC_REL,
        "recording is best-effort, and a failed append does not fail the recall",
        "#4000",
        cache,
    )


CHECKS: Tuple[Tuple[str, Callable[[Path], None]], ...] = (
    ("changelog_no_duplicate_bullets_8583", check_changelog_no_duplicate_bullets_8583),
    ("identity_docs_pins_8504_8510", check_identity_docs_pins_8504_8510),
    ("epoch_contract_conformance_1853", check_epoch_contract_conformance_1853),
    ("signed_rule_pack_template_1980", check_signed_rule_pack_template_1980),
    ("claude_md_vote_shape_8604", check_claude_md_vote_shape_8604),
    ("wake_hub_verifier_wording_7786", check_wake_hub_verifier_wording_7786),
    ("wake_sink_scope_wording_7790", check_wake_sink_scope_wording_7790),
    ("fit_docs_b_false_claims_4000_4009", check_fit_docs_b_false_claims_4000_4009),
)


def run_all_checks(root: Path, only: Optional[Sequence[str]] = None) -> Tuple[int, List[str]]:
    """Run all (or selected) checks against ``root``. Return (exit_code, messages)."""
    selected = list(CHECKS)
    if only:
        wanted = set(only)
        known = {name for name, _ in CHECKS}
        unknown = sorted(wanted - known)
        if unknown:
            return EXIT_UNUSABLE, [f"unknown check(s): {', '.join(unknown)}"]
        selected = [(name, fn) for name, fn in CHECKS if name in wanted]
    failures: List[str] = []
    unusable: List[str] = []
    for name, fn in selected:
        try:
            fn(root)
        except UnusableInputError as exc:
            unusable.append(f"[{name}] UNUSABLE: {exc}")
        except GateFailure as exc:
            failures.append(f"[{name}] FAIL: {exc}")
    if unusable:
        return EXIT_UNUSABLE, unusable + failures
    if failures:
        return EXIT_VIOLATION, failures
    return EXIT_OK, [f"PASS: all {len(selected)} migrated doc gates green"]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=str(DEFAULT_ROOT), help="repository root directory")
    parser.add_argument("--check", action="append", default=[], help="run only the named check(s)")
    parser.add_argument("--list", action="store_true", help="list registered check IDs and exit")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else EXIT_UNUSABLE
    if args.list:
        for name, _ in CHECKS:
            wa.out(name)
        return EXIT_OK
    root = Path(args.root)
    if not root.is_dir():
        wa.err(f"check_migrated_doc_gates: root is not a directory: {root}")
        return EXIT_UNUSABLE
    rc, messages = run_all_checks(root, only=args.check or None)
    emit = wa.out if rc == EXIT_OK else wa.err
    for msg in messages:
        emit(msg)
    return rc


if __name__ == "__main__":
    sys.exit(main())
