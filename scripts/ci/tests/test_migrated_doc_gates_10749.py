#!/usr/bin/env python3
"""Unit tests (positive + mutated-doc negative + parser adversarial) for check_migrated_doc_gates.py (#10749).

Run: python3 -I scripts/ci/tests/test_migrated_doc_gates_10749.py
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "scripts" / "ci" / "check_migrated_doc_gates.py"
SPEC = importlib.util.spec_from_file_location("check_migrated_doc_gates_10749", SCRIPT)
gate = importlib.util.module_from_spec(SPEC)
sys.modules["check_migrated_doc_gates_10749"] = gate
SPEC.loader.exec_module(gate)

SCRATCH_ROOT = REPO / ".local-runs" / "migrated-doc-gates-10749"
SRC_DIR = "src"


def _write(root: Path, parts, content: str) -> Path:
    path = root.joinpath(*parts)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(content.encode("utf-8"))
    return path


def _copy_real(root: Path, parts) -> Path:
    src = REPO.joinpath(*parts)
    dst = root.joinpath(*parts)
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dst)
    return dst


class LiveRepoChecks(unittest.TestCase):
    """Positive tests against the live repository tree."""

    def test_all_eight_checks_pass_on_live_repo(self):
        rc, messages = gate.run_all_checks(REPO)
        self.assertEqual(rc, gate.EXIT_OK, messages)
        self.assertEqual(len(gate.CHECKS), 8)

    def test_cli_pass_list_and_unknown_check_exit_codes(self):
        res = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), "--root", str(REPO)],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("PASS: all 8 migrated doc gates green", res.stdout)

        listed = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), "--list"],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(listed.returncode, 0)
        self.assertEqual(len(listed.stdout.splitlines()), 8)

        bad = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), "--root", str(REPO), "--check", "no_such_check"],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(bad.returncode, gate.EXIT_UNUSABLE)
        self.assertIn("unknown check", bad.stderr)


class MutatedDocNegativeTests(unittest.TestCase):
    """Negative tests proving every migrated gate catches real doc regressions and fails closed."""

    def setUp(self):
        SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
        self.work = Path(tempfile.mkdtemp(prefix="mdg10749-", dir=str(SCRATCH_ROOT)))

    def tearDown(self):
        shutil.rmtree(str(self.work), ignore_errors=True)

    # --- 1. CHANGELOG.md (#8583) ---
    def test_changelog_allows_repeats_across_sections_but_fails_duplicate_in_same_section(self):
        _write(self.work, gate.CHANGELOG_REL, (
            "## [1.0.1]\n- Fix alpha.\n- Fix beta.\n\n## [1.0.0]\n- Fix alpha.\n"
        ))
        gate.check_changelog_no_duplicate_bullets_8583(self.work)

        _write(self.work, gate.CHANGELOG_REL, (
            "## [1.0.1]\n- Fix alpha.\n- Fix beta.\n- Fix alpha.\n"
        ))
        with self.assertRaises(gate.GateFailure) as ctx:
            gate.check_changelog_no_duplicate_bullets_8583(self.work)
        self.assertIn("duplicated bullet", str(ctx.exception))
        self.assertIn("[## [1.0.1]]", str(ctx.exception))

    # --- 2. Identity docs pins (#8504 / #8510) ---
    def test_identity_docs_catches_wrong_class_secret_label_duplicate_and_stale_attestation(self):
        _copy_real(self.work, gate.ARCH_REF_REL)
        _copy_real(self.work, gate.ADMIN_GUIDE_REL)
        gate.check_identity_docs_pins_8504_8510(self.work)

        # Mutate ARCH_REF class to secret
        arch_path = self.work.joinpath(*gate.ARCH_REF_REL)
        orig_arch = arch_path.read_text(encoding="utf-8")
        arch_path.write_text(orig_arch.replace(gate.AGENT_ID_CLASS, "secret"), encoding="utf-8")
        with self.assertRaises(gate.GateFailure):
            gate.check_identity_docs_pins_8504_8510(self.work)

        # Restore arch and verify bare CR / Unicode line separators cannot split a table row to hide "secret"
        arch_path.write_text(
            "| `AI_MEMORY_AGENT_ID` | a | b | c | d | config (override-authority) |\r secret |\n",
            encoding="utf-8",
        )
        with self.assertRaises(gate.GateFailure) as ctx:
            gate.check_identity_docs_pins_8504_8510(self.work)
        self.assertIn("secret", str(ctx.exception))

        # Restore arch and mutate ADMIN_GUIDE with stale attestation phrase
        arch_path.write_text(orig_arch, encoding="utf-8")
        admin_path = self.work.joinpath(*gate.ADMIN_GUIDE_REL)
        admin_path.write_text(
            admin_path.read_text(encoding="utf-8") + f"\nNote: {gate.STALE_ATTESTATION}\n",
            encoding="utf-8",
        )
        with self.assertRaises(gate.GateFailure) as ctx:
            gate.check_identity_docs_pins_8504_8510(self.work)
        self.assertIn("obsolete federation claim", str(ctx.exception))

    # --- 3. Epoch manifest schema (#1853) ---
    def test_epoch_schema_catches_missing_field_open_additional_diversity_and_unfrozen(self):
        schema_path = _copy_real(self.work, gate.EPOCH_SCHEMA_REL)
        orig = json.loads(schema_path.read_text(encoding="utf-8"))
        gate.check_epoch_contract_conformance_1853(self.work)

        # Missing ruled field
        m1 = json.loads(json.dumps(orig))
        del m1["properties"]["content_hash"]
        schema_path.write_text(json.dumps(m1), encoding="utf-8")
        with self.assertRaises(gate.GateFailure) as ctx:
            gate.check_epoch_contract_conformance_1853(self.work)
        self.assertIn("content_hash", str(ctx.exception))

        # Open additionalProperties
        m2 = json.loads(json.dumps(orig))
        m2["additionalProperties"] = True
        schema_path.write_text(json.dumps(m2), encoding="utf-8")
        with self.assertRaises(gate.GateFailure) as ctx:
            gate.check_epoch_contract_conformance_1853(self.work)
        self.assertIn("additionalProperties", str(ctx.exception))

        # Banned diversity field
        m3 = json.loads(json.dumps(orig))
        m3["properties"]["diversity_score"] = {"type": "number"}
        schema_path.write_text(json.dumps(m3), encoding="utf-8")
        with self.assertRaises(gate.GateFailure) as ctx:
            gate.check_epoch_contract_conformance_1853(self.work)
        self.assertIn("diversity", str(ctx.exception))

        # Unfrozen utility_weights
        m4 = json.loads(json.dumps(orig))
        m4["properties"]["utility_weights"]["properties"]["frozen_within_epoch"]["const"] = False
        schema_path.write_text(json.dumps(m4), encoding="utf-8")
        with self.assertRaises(gate.GateFailure) as ctx:
            gate.check_epoch_contract_conformance_1853(self.work)
        self.assertIn("frozen_within_epoch", str(ctx.exception))

        # Duplicate JSON key smuggling unsafe additionalProperties before safe one
        raw_dup = json.dumps(orig).replace(
            '"additionalProperties": false',
            '"additionalProperties": true, "additionalProperties": false',
            1,
        )
        schema_path.write_text(raw_dup, encoding="utf-8")
        with self.assertRaises(gate.GateFailure) as ctx:
            gate.check_epoch_contract_conformance_1853(self.work)
        self.assertIn("duplicate JSON key", str(ctx.exception))

    # --- 4. Signed rule-pack template (#1980) ---
    def test_rule_pack_template_catches_enabled_signed_real_path_and_non_example(self):
        tmpl_path = _copy_real(self.work, gate.RULE_PACK_TEMPLATE_REL)
        orig = json.loads(tmpl_path.read_text(encoding="utf-8"))
        gate.check_signed_rule_pack_template_1980(self.work)

        # Enabled rule
        m1 = json.loads(json.dumps(orig))
        m1["rules"][0]["enabled"] = True
        tmpl_path.write_text(json.dumps(m1), encoding="utf-8")
        with self.assertRaises(gate.GateFailure) as ctx:
            gate.check_signed_rule_pack_template_1980(self.work)
        self.assertIn("DISABLED", str(ctx.exception))

        # Signed rule
        m2 = json.loads(json.dumps(orig))
        m2["rules"][0]["signature"] = "deadbeef"
        tmpl_path.write_text(json.dumps(m2), encoding="utf-8")
        with self.assertRaises(gate.GateFailure) as ctx:
            gate.check_signed_rule_pack_template_1980(self.work)
        self.assertIn("UNSIGNED", str(ctx.exception))

        # Real path/binary matcher
        m3 = json.loads(json.dumps(orig))
        m3["rules"][0]["matcher"] = {"binary": "cargo", "note": "example"}
        tmpl_path.write_text(json.dumps(m3), encoding="utf-8")
        with self.assertRaises(gate.GateFailure) as ctx:
            gate.check_signed_rule_pack_template_1980(self.work)
        self.assertIn("cargo", str(ctx.exception))

        # Reason missing EXAMPLE
        m4 = json.loads(json.dumps(orig))
        m4["rules"][0]["reason"] = "Block production traffic."
        tmpl_path.write_text(json.dumps(m4), encoding="utf-8")
        with self.assertRaises(gate.GateFailure) as ctx:
            gate.check_signed_rule_pack_template_1980(self.work)
        self.assertIn("EXAMPLE", str(ctx.exception))

        # Duplicate JSON key smuggling enabled: true before enabled: false
        raw_dup = json.dumps(orig).replace('"enabled": false', '"enabled": true, "enabled": false', 1)
        tmpl_path.write_text(raw_dup, encoding="utf-8")
        with self.assertRaises(gate.GateFailure) as ctx:
            gate.check_signed_rule_pack_template_1980(self.work)
        self.assertIn("duplicate JSON key", str(ctx.exception))

    # --- 5. CLAUDE.md crossroads vote shape (#8604) ---
    def test_claude_md_catches_fixture_drift_and_superseded_markers(self):
        claude_path = _copy_real(self.work, gate.CLAUDE_MD_REL)
        fixture_path = _copy_real(self.work, gate.CROSSROADS_FIXTURE_REL)
        gate.check_claude_md_vote_shape_8604(self.work)

        # Mutate live section by 1 word
        orig = claude_path.read_text(encoding="utf-8")
        claude_path.write_text(orig.replace("3 concurrent", "4 concurrent", 1), encoding="utf-8")
        with self.assertRaises(gate.GateFailure) as ctx:
            gate.check_claude_md_vote_shape_8604(self.work)
        self.assertIn("Rule-Change-Approved-By", str(ctx.exception))

        # Mutate BOTH live and fixture to bring back superseded 5-agent wording
        mutated_fixture = fixture_path.read_text(encoding="utf-8") + "\nRun 5 parallel reviewers.\n"
        fixture_path.write_text(mutated_fixture, encoding="utf-8")
        claude_path.write_text(orig.replace(
            REPO.joinpath(*gate.CROSSROADS_FIXTURE_REL).read_text(encoding="utf-8"),
            mutated_fixture,
        ), encoding="utf-8")
        with self.assertRaises(gate.GateFailure) as ctx:
            gate.check_claude_md_vote_shape_8604(self.work)
        self.assertIn("5 parallel", str(ctx.exception))

    # --- 6. Wake-hub verifier wording (#7786) ---
    def test_wake_hub_wording_catches_stale_clause_and_missing_fallback_doc(self):
        for site in gate.WAKE_HUB_SITES:
            _copy_real(self.work, site)
        gate.check_wake_hub_verifier_wording_7786(self.work)

        # Line-broken stale clause in ARCHITECTURE_REFERENCE.md
        arch = self.work.joinpath(*gate.ARCH_REF_REL)
        orig_arch = arch.read_text(encoding="utf-8")
        arch.write_text(orig_arch + "\nVerification lands in\n[#3468].\n", encoding="utf-8")
        with self.assertRaises(gate.GateFailure) as ctx:
            gate.check_wake_hub_verifier_wording_7786(self.work)
        self.assertIn("lands in [#3468]", str(ctx.exception))

        # Restore arch, drop DenyAllVerifier from wake_hub/mod.rs
        arch.write_text(orig_arch, encoding="utf-8")
        wh_mod = self.work.joinpath(*gate.WAKE_HUB_MOD_REL)
        wh_mod.write_text(
            wh_mod.read_text(encoding="utf-8").replace(gate.WAKE_HUB_FALLBACK_VERIFIER, "AllowAll"),
            encoding="utf-8",
        )
        with self.assertRaises(gate.GateFailure) as ctx:
            gate.check_wake_hub_verifier_wording_7786(self.work)
        self.assertIn(gate.WAKE_HUB_FALLBACK_VERIFIER, str(ctx.exception))

    # --- 7. Wake-sink scope wording (#7790) ---
    def test_wake_sink_wording_catches_stale_3505_and_missing_own_inbox_sentence(self):
        for site in gate.WAKE_SINK_SITES:
            _copy_real(self.work, site)
        gate.check_wake_sink_scope_wording_7790(self.work)

        # Stale clause in wake_sink/uds.rs comment
        uds = self.work.joinpath(*gate.WAKE_SINK_SITES[2])
        orig_uds = uds.read_text(encoding="utf-8")
        uds.write_text(orig_uds + "\n// own-inbox only until\n// #3505\n", encoding="utf-8")
        with self.assertRaises(gate.GateFailure) as ctx:
            gate.check_wake_sink_scope_wording_7790(self.work)
        self.assertIn("until #3505", str(ctx.exception))

        # Restore uds, remove own-inbox sentence from wake_sink/mod.rs
        uds.write_text(orig_uds, encoding="utf-8")
        ws_mod = self.work.joinpath(*gate.WAKE_SINK_MOD_REL)
        ws_mod.write_text("// empty doc\n", encoding="utf-8")
        with self.assertRaises(gate.GateFailure) as ctx:
            gate.check_wake_sink_scope_wording_7790(self.work)
        self.assertIn("own-inbox sentence", str(ctx.exception))

    # --- 8. FIT docs-B false claims (#4000 / #4006 / #9017) ---
    def test_fit_docs_b_catches_deferred_tls_false_default_and_gapless_audit_claims(self):
        for rel in (
            (SRC_DIR, "cli", "tls.rs"),
            (SRC_DIR, "daemon_runtime.rs"),
            (SRC_DIR, "daemon_runtime", "cli_subargs.rs"),
            gate.CLI_REFERENCE_REL,
            gate.DOCS_SECURITY_REL,
            gate.AUDIT_TRAIL_DOC_REL,
            gate.HONEST_LIMITATIONS_REL,
            gate.NSA_CSI_DOC_REL,
        ):
            _copy_real(self.work, rel)
        _write(
            self.work,
            (SRC_DIR, "storage", "links.rs"),
            'tracing::warn!("failed to append memory_link.created audit row");\n',
        )
        gate.check_fit_docs_b_false_claims_4000_4009(self.work)

        # Mutate docs/SECURITY.md with inflected false default claim
        sec = self.work.joinpath(*gate.DOCS_SECURITY_REL)
        orig_sec = sec.read_text(encoding="utf-8")
        sec.write_text(orig_sec + "\nWithout an allowlist, sync accepts any peer.\n", encoding="utf-8")
        with self.assertRaises(gate.GateFailure) as ctx:
            gate.check_fit_docs_b_false_claims_4000_4009(self.work)
        self.assertIn("accept any peer", str(ctx.exception))

        # Restore SECURITY.md, mutate audit-trail-coverage.md with forbidden gapless claim
        sec.write_text(orig_sec, encoding="utf-8")
        audit_doc = self.work.joinpath(*gate.AUDIT_TRAIL_DOC_REL)
        audit_doc.write_text(
            audit_doc.read_text(encoding="utf-8") + "\n**All memory writes** via `signed_events.append`\n",
            encoding="utf-8",
        )
        with self.assertRaises(gate.GateFailure) as ctx:
            gate.check_fit_docs_b_false_claims_4000_4009(self.work)
        self.assertIn("#4000", str(ctx.exception))

    def test_symlink_and_missing_files_fail_closed_with_unusable(self):
        # Missing file -> UnusableInputError (exit 2)
        rc, msgs = gate.run_all_checks(self.work, only=["changelog_no_duplicate_bullets_8583"])
        self.assertEqual(rc, gate.EXIT_UNUSABLE, msgs)

        # Symlink escaping root -> UnusableInputError (exit 2)
        outer = Path(tempfile.mkdtemp(prefix="mdg10749-out-", dir=str(SCRATCH_ROOT)))
        try:
            real_cl = outer / "CHANGELOG.md"
            real_cl.write_text("## [1.0.0]\n- ok\n", encoding="utf-8")
            os.symlink(str(real_cl), str(self.work / "CHANGELOG.md"))
            rc, msgs = gate.run_all_checks(self.work, only=["changelog_no_duplicate_bullets_8583"])
            self.assertEqual(rc, gate.EXIT_UNUSABLE, msgs)
            self.assertIn("symlink", "\n".join(msgs))
        finally:
            shutil.rmtree(str(outer), ignore_errors=True)


class CrossroadsPrefixParser8604(unittest.TestCase):
    """1:1 port of the 29 prefix/fence/comment/bare-CR parser tests from tests/claude_md_vote_shape_8604.rs."""

    FENCE_LINE = "```\n"
    NEXT_SECTION_LINE = "\n## Next section\n"

    @classmethod
    def setUpClass(cls):
        cls.fixture = REPO.joinpath(*gate.CROSSROADS_FIXTURE_REL).read_text(encoding="utf-8")

    def wrapped(self, prefix: str, suffix: str = "") -> str:
        return f"{prefix}{self.fixture}{suffix}"

    def assert_fails_with(self, text: str, expected_substr: str):
        with self.assertRaises(gate.GateFailure) as ctx:
            gate.crossroads_section(text)
        self.assertIn(expected_substr, str(ctx.exception))

    def test_open_fence_variants_fail_closed(self):
        cases = (
            ("unclosed backtick", self.wrapped(f"intro\n{self.FENCE_LINE}")),
            ("fence closed after next heading", self.wrapped(f"intro\n{self.FENCE_LINE}", f"{self.NEXT_SECTION_LINE}{self.FENCE_LINE}")),
            ("unclosed tilde", self.wrapped("intro\n~~~~\n")),
            ("backtick info string with backtick", self.wrapped("intro\n``` a`b\n```\n")),
            ("closer with U+00A0", self.wrapped("```\ncode\n```\u00a0\n")),
            ("closer with U+3000", self.wrapped("```\ncode\n```\u3000\n")),
            ("closer with form feed", self.wrapped("```\ncode\n```\u000c\n")),
        )
        for label, text in cases:
            with self.subTest(label=label):
                self.assert_fails_with(text, "inside an open fenced code block")

    def test_html_comment_opener_variants_refused(self):
        cases = (
            ("opened previous line", self.wrapped("intro\n<!-- hidden\n", f"{self.NEXT_SECTION_LINE}-->\n")),
            ("closed multiline", self.wrapped("intro\n<!-- a\nb -->\n")),
            ("in inline code span", self.wrapped("intro `<!--` code\n")),
            ("fence opener after open inline comment", self.wrapped(f"intro <!-- x\n{self.FENCE_LINE}-->\n", f"{self.NEXT_SECTION_LINE}{self.FENCE_LINE}")),
            ("fence lines after line-start comment", self.wrapped(f"<!-- x\n{self.FENCE_LINE}{self.FENCE_LINE}")),
            ("midline then linestart comment", self.wrapped(f"p <!-- a\n<!-- b\n{self.FENCE_LINE}{self.FENCE_LINE}")),
            ("block comment end line reopen", self.wrapped(f"<!-- a --> <!-- b\n{self.FENCE_LINE}-->\n", f"{self.NEXT_SECTION_LINE}{self.FENCE_LINE}")),
            ("midline then bare linestart comment", self.wrapped(f"x <!-- a\n<!--\n{self.FENCE_LINE}-->\n", f"{self.NEXT_SECTION_LINE}{self.FENCE_LINE}")),
            ("closed on its own line", self.wrapped("intro\n<!-- note -->\n")),
        )
        for label, text in cases:
            with self.subTest(label=label):
                self.assert_fails_with(text, "HTML comment opener in the prefix is refused")

    def test_indented_fence_opener_variants_refused(self):
        cases = (
            ("list item fence then col-0 fence", self.wrapped(f"- item\n  {self.FENCE_LINE}{self.FENCE_LINE}", f"{self.NEXT_SECTION_LINE}{self.FENCE_LINE}")),
            ("list item fence then comment", self.wrapped(f"- item\n  {self.FENCE_LINE}<!--\n{self.FENCE_LINE}")),
        )
        for label, text in cases:
            with self.subTest(label=label):
                self.assert_fails_with(text, "indented fence opener in the prefix is refused")

    def test_bare_cr_variants_refused(self):
        for label, prefix in (
            ("bare CR then backtick fence", "intro\r```\n"),
            ("bare CR then tilde fence", "intro\r~~~\n"),
            ("CR-only lines then fence", "a\rb\r```\n"),
        ):
            with self.subTest(label=label):
                self.assert_fails_with(self.wrapped(prefix), "bare CR in the prefix is refused")

    def test_valid_prefixes_pass(self):
        for label, prefix in (
            ("closed fence", f"intro\n{self.FENCE_LINE}code\n{self.FENCE_LINE}"),
            ("comment inside earlier fence", f"{self.FENCE_LINE}<!-- literal\n{self.FENCE_LINE}"),
            ("crlf before heading", "intro\r\n"),
            ("inline code span line", "intro\n```code```\n"),
            ("closer followed by tab", "```\ncode\n```\t\n"),
            ("four-space indented backtick", "intro\n    ```\n"),
            ("comment opener inside col-0 fence", f"{self.FENCE_LINE}a <!-- b\n{self.FENCE_LINE}"),
            ("crlf-only prefix", "a\r\nb\r\n"),
        ):
            with self.subTest(label=label):
                self.assertEqual(gate.crossroads_section(self.wrapped(prefix)), self.fixture)

    def test_clean_characters_and_html_detectors(self):
        for bad, expected in (
            (self.fixture + "\u200b", "non-allowlisted"),
            (self.fixture + "\x07", "ASCII control"),
            (self.fixture + "\\", "forbidden character"),
            (self.fixture + "<span>x</span>", "HTML tag"),
            (self.fixture + "&nbsp;", "HTML entity"),
            (self.fixture + "&#53;", "HTML entity"),
        ):
            with self.subTest(expected=expected):
                with self.assertRaises(gate.GateFailure) as ctx:
                    gate.assert_clean_characters("test", bad)
                self.assertIn(expected, str(ctx.exception))


class FalseDefaultClaimInflectionsR2L1(unittest.TestCase):
    """1:1 port of the R2-L1 inflection, legal-text, and 1 MiB linear-time tests."""

    ACCEPT_INFLECTIONS = ("accept", "accepts", "accepted", "accepting")
    ACCEPT_OBJECTS = (
        ("client", "accept any client"),
        ("clients", "accept any client"),
        ("peer", "accept any peer"),
        ("peers", "accept any peer"),
    )
    MUTANTS = (
        ("The daemon trust no one by default.", "trusts no one by default"),
        ("The daemon trusted no one by default.", "trusts no one by default"),
        ("The daemon falls back to plain HTTP.", "falls back to plain http"),
        ("The daemon is falling back to plain HTTP.", "falls back to plain http"),
        ("A keyless bind is refusing on every host.", "is refused on every host"),
        ("API key + mTLS gates inbound traffic.", "api key + mtls gate inbound"),
        ("It trusted peers on the mTLS allowlist.", "trusts peers on the mtls allowlist"),
        ("It trusts peer on the mTLS allowlist.", "trusts peers on the mtls allowlist"),
        ("An API key is required on loopback.", "required on loopback"),
        ("API keys are required on loopback.", "required on loopback"),
        ("A key is requiring on loopback.", "required on loopback"),
    )
    LEGAL = (
        "Privileged endpoints (POST /memories, /links, /agents, /subscriptions) accept any caller "
        "that reaches this listener.",
        "TLS enabled but mTLS NOT configured: no client certificate is requested, so the TLS "
        "transport admits any client; the sync endpoints still refuse a peer that is not enrolled.",
        "serve never serves plaintext HTTP.",
        "a keyless bind to a non-loopback address is refused at boot",
        "with AI_MEMORY_REQUIRE_API_KEY=1 a keyless bind is refused on every address, loopback "
        "included",
        "the TLS handshake also refuses a client without an allowlisted certificate",
    )

    def test_false_default_claim_inflections_are_findings(self):
        for verb in self.ACCEPT_INFLECTIONS:
            for noun, form in self.ACCEPT_OBJECTS:
                sentence = f"Without an allowlist, sync {verb} any {noun}."
                self.assertEqual(gate.false_claim_form(sentence.lower()), form, sentence)
        for sentence, form in self.MUTANTS:
            self.assertEqual(gate.false_claim_form(sentence.lower()), form, sentence)

    def test_legal_sentences_stay_legal_and_1mib_scan_is_linear(self):
        for sentence in self.LEGAL:
            self.assertIsNone(gate.false_claim_form(sentence.lower()), sentence)
        unit = "the daemon accepts a signed request from an enrolled peer. "
        big = unit * ((1 << 20) // len(unit))
        t0 = time.monotonic()
        self.assertIsNone(gate.false_claim_form(big))
        self.assertEqual(gate.false_claim_form(big + "sync accepts any client."), "accept any client")
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 5.0, f"1 MiB scan took {elapsed:.2f}s")


class RustLinesEofBareCrTests(unittest.TestCase):
    """#10753: _rust_lines() must match Rust str::lines() for bare CR at EOF."""

    def test_eof_bare_cr_preserved_and_lf_terminated_cr_stripped(self):
        self.assertEqual(gate._rust_lines(""), [])
        self.assertEqual(gate._rust_lines("a\r"), ["a\r"])
        self.assertEqual(gate._rust_lines("\r"), ["\r"])
        self.assertEqual(gate._rust_lines("a\r\nb\r"), ["a", "b\r"])
        self.assertEqual(gate._rust_lines("a\r\n"), ["a"])
        self.assertEqual(gate._rust_lines("\r\n"), [""])
        self.assertEqual(gate._rust_lines("a\nb\r\n"), ["a", "b"])


if __name__ == "__main__":
    unittest.main()
