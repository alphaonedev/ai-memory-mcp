"""The example agent profiles read real pane shapes as expected; the expected states are written out by hand."""

import unittest

from a2alib import busy, config as cfgmod

from tests import support

PROFILE_FILE = support.TOOLS_DIR / "examples" / "profiles.toml"
LIMIT = 262144
IDLE, BUSY, TYPED, NO_PROMPT, EMPTY = (busy.PaneState.IDLE, busy.PaneState.BUSY, busy.PaneState.TYPED,
                                       busy.PaneState.NO_PROMPT, busy.PaneState.EMPTY)

# (profile, screen, expected state); every expected state is written by hand from what the pane shows.
TABLE = (
    ("claude-code", "output\n\u276f \n", IDLE),
    ("claude-code", "output\n\u276f\u00a0\n", IDLE),
    ("claude-code", "output\n\u2502 > \u2502\n", IDLE),
    ("claude-code", "output\n\u276f fix the parser\n", TYPED),
    ("claude-code", "output\n\u2502 > half typed   \u2502\n", TYPED),
    ("claude-code", "output\n\u276f [Pasted text #1 +12 lines]\n", TYPED),
    ("claude-code", "\u2733 Thinking (esc to interrupt)\n\u276f \n", BUSY),
    ("claude-code", "\u2502 Do you want to proceed?\n\u276f 1. Yes\n", BUSY),
    ("claude-code", "  Allow command? (y/n)\n", BUSY),
    ("claude-code", "plain log line\nanother\n", NO_PROMPT),
    ("claude-code", "", EMPTY),
    ("claude-code", "\n\n   \n", EMPTY),
    ("codex", "output\n\u203a \n", IDLE),
    ("codex", "output\n\u203a Ask Codex to do anything\n", IDLE),
    ("codex", "output\n\u203a write the tests\n", TYPED),
    ("codex", "Working (esc to interrupt)\n\u203a \n", BUSY),
    ("codex", "no prompt here\n", NO_PROMPT),
    ("generic-shell", "user@host:~$ \n", IDLE),
    ("generic-shell", "root@host:/# \n", IDLE),
    ("generic-shell", "user@host:~$ make test\n", TYPED),
    ("generic-shell", "compiling...\n", NO_PROMPT),
)

EXPECTED_PROFILES = {"claude-code", "codex", "generic-shell"}


def load_profile(case, name):
    root = support.scratch(case)
    return support.make_config(root, profile={"name": name, "file": str(PROFILE_FILE)}).profile


class ProfileTableTest(unittest.TestCase):
    def test_profile_names(self):
        document = cfgmod.read_document(PROFILE_FILE, "profile file")
        self.assertEqual(set(document["profiles"]), EXPECTED_PROFILES)

    def test_table(self):
        profiles = {name: load_profile(self, name) for name in EXPECTED_PROFILES}
        for name, screen, expected in TABLE:
            with self.subTest(profile=name, screen=screen):
                self.assertIs(busy.classify_pane(screen, profiles[name], LIMIT), expected)

    def test_table_covers_every_state_and_profile(self):
        self.assertEqual({row[0] for row in TABLE}, EXPECTED_PROFILES)
        self.assertEqual({row[2] for row in TABLE}, set(busy.PaneState))

    def test_failed_capture_is_empty(self):
        self.assertIs(busy.classify_pane(None, load_profile(self, "codex"), LIMIT), EMPTY)

    def test_inline_profile_overrides_file(self):
        root = support.scratch(self)
        config = support.make_config(root, profile={"name": "codex", "file": str(PROFILE_FILE)},
                                     profiles={"codex": {"prompt_patterns": ["^>> ?(?P<typed>.*)$"]}})
        self.assertIs(busy.classify_pane("x\n>> \n", config.profile, LIMIT), IDLE)
        self.assertIs(busy.classify_pane("x\n\u203a \n", config.profile, LIMIT), NO_PROMPT)

    def test_busy_only_in_tail(self):
        profile = load_profile(self, "claude-code")
        self.assertIs(busy.classify_pane("(esc to interrupt)\n" + "line\n" * 50 + "\u276f \n", profile, LIMIT), IDLE)
        self.assertIs(busy.classify_pane("(esc to interrupt)\n" + "line\n" * 30 + "\u276f \n", profile, LIMIT), BUSY)


if __name__ == "__main__":
    unittest.main()
