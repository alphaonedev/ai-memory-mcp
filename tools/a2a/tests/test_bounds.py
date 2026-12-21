"""Every scanner over untrusted text finishes a 100K+ adversarial input under a wall-clock ceiling.

The ceilings are far above the measured cost (milliseconds) and far below what a quadratic scan of these inputs
takes (minutes), so a regression to super-linear matching fails here without making the suite flaky.
"""

import json
import time
import unittest

from a2alib import busy, text as textmod, triage

from tests import support

PROFILE_FILE = support.TOOLS_DIR / "examples" / "profiles.toml"
EXAMPLE_PROFILES = ("claude-code", "codex", "generic-shell")  # test_profiles pins this set against the file
BIG = 200_000
CEILING_SECS = 2.0
LIMIT = 262_144


def timed(case, func, *args):
    """func(*args), failing `case` if it takes CEILING_SECS or more."""
    started = time.monotonic()
    result = func(*args)
    elapsed = time.monotonic() - started
    case.assertLess(elapsed, CEILING_SECS, "%s took %.2f s on a %d-char input" % (func.__name__, elapsed, BIG))
    return result


def pane_inputs():
    """Adversarial pane captures: long lines, many lines, prompt glyphs and busy-marker fragments repeated."""
    return {
        "one-long-line": "x" * BIG,
        "one-long-prompt-line": "\u276f " + "a " * (BIG // 2),
        "glyph-run": "\u276f" * BIG,
        "codex-glyph-run": "\u203a " * (BIG // 2),
        "many-lines": "line\n" * (BIG // 5),
        "busy-fragments": "(esc to interr" * (BIG // 14),
        "shell-prompts": "user@host:~$ " * (BIG // 13),
        "blank-lines": "\n" * BIG,
        "nbsp-run": "\u00a0" * BIG,
    }


class PaneBoundTest(unittest.TestCase):
    def test_every_example_profile_is_bounded(self):
        root = support.scratch(self)
        for name in EXAMPLE_PROFILES:
            profile = support.make_config(root, profile={"name": name, "file": str(PROFILE_FILE)}).profile
            for label, capture in pane_inputs().items():
                with self.subTest(profile=name, input=label):
                    self.assertGreaterEqual(len(capture), 100_000)
                    state = timed(self, busy.classify_pane, capture, profile, LIMIT)
                    self.assertIsInstance(state, busy.PaneState)


class TriageBoundTest(unittest.TestCase):
    def answers(self):
        padding = "p" * BIG
        return {
            "jev-padded": json.dumps({"cls": {"choice": "status", "probabilities": {"status": 0.9}}, "x": padding}),
            "command-padded": json.dumps({"choice": "noise", "confidence": 0.9, "x": padding}),
            "nesting": "[" * BIG + "]" * BIG,
            "garbage": "\xff" * BIG,
            "many-keys": json.dumps({"k%d" % i: i for i in range(BIG // 8)}),
        }

    def test_parsers_refuse_oversize_answers_fast(self):
        for label, answer in self.answers().items():
            raw = answer.encode("utf-8", "surrogatepass")
            self.assertGreater(len(raw), triage.MAX_ANSWER_BYTES)
            for parse in (triage.parse_jev_output, triage.parse_command_output):
                with self.subTest(input=label, parser=parse.__name__):
                    self.assertIsNone(timed(self, parse, raw))

    def test_nesting_just_under_the_cap_is_refused_fast(self):
        depth = triage.MAX_ANSWER_BYTES // 2 - 1
        raw = ("[" * depth + "]" * depth).encode("ascii")
        for parse in (triage.parse_jev_output, triage.parse_command_output):
            with self.subTest(parser=parse.__name__):
                self.assertIsNone(timed(self, parse, raw))


class TextBoundTest(unittest.TestCase):
    INPUTS = {
        "url-schemes": "a://" * (BIG // 4),
        "userinfo-no-at": "https://" + "u" * BIG,
        "pair-keys": "token=" * (BIG // 6),
        "pair-values": "password: " + "v" * BIG,
        "bearer": "bearer " * (BIG // 7),
        "token-prefixes": "sk-" * (BIG // 3),
        "key-headers": "-----BEGIN " * (BIG // 11),
        "controls": "\x1b[2J\u202e\u2028" * (BIG // 6),
        "whitespace": " \t\n" * (BIG // 3),
    }

    def test_scrub_sanitize_one_line_are_bounded(self):
        for label, value in self.INPUTS.items():
            for func in (textmod.scrub, textmod.sanitize, textmod.sanitize_multiline, textmod.one_line):
                with self.subTest(input=label, func=func.__name__):
                    self.assertGreaterEqual(len(value), 100_000)
                    self.assertIsInstance(timed(self, func, value), str)

    def test_triage_state_is_bounded_and_cut(self):
        state = timed(self, triage.triage_state, "t" * BIG, "token=" * (BIG // 6))
        self.assertEqual(len(state), triage.TRIAGE_STATE_CHARS)
