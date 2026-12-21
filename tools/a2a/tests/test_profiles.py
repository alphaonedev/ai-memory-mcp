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
    ("claude-code", "\u2733 Thinking (esc to interrupt)\n\n\u256d\u2500\u2500\u256e\n\u2502 > \u2502\n\u2570\u2500\u2500\u256f\n",
     BUSY),
    ("claude-code", "output\n\u276f \n  esc to interrupt\n", BUSY),
    # Quoted markers: a message that names a busy marker is echoed in the transcript, it is not the agent's status.
    ("claude-code", "> notice: please esc to interrupt the build\n\u276f \n", IDLE),
    ("claude-code", "> esc to interrupt\nreply text\n\u276f \n", IDLE),
    ("claude-code", "> Do you want to merge it?\n\u276f \n", IDLE),
    ("claude-code", "message: esc to interrupt\none\ntwo\nthree\nfour\n\u276f \n", IDLE),
    ("claude-code", "> Allow command? said the doc\n\u2502 > half typed \u2502\n", TYPED),
    ("codex", "\u203a esc to interrupt\n\u203a \n", IDLE),
    ("codex", "\u203a esc to interrupt\nreply\n\u203a \n", IDLE),
    ("codex", "output\n\u203a \n  esc to interrupt\n", BUSY),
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

    def test_busy_only_in_the_footer(self):
        """The status region is the lines below the prompt and at most footer_lines text lines above it; blank and
        border lines do not count, and an echoed or earlier prompt line ends it."""
        profile = load_profile(self, "claude-code")
        cases = (
            ("(esc to interrupt)\n" + "line\n" * 2 + "\u276f \n", BUSY),
            ("(esc to interrupt)\n" + "line\n" * 3 + "\u276f \n", IDLE),
            ("(esc to interrupt)\n" + "line\n" * 30 + "\u276f \n", IDLE),
            ("(esc to interrupt)\n" + "\n" * 10 + "\u2500" * 20 + "\n\u276f \n", BUSY),
            ("(esc to interrupt)\n\u276f old\nline\n\u276f \n", IDLE),
        )
        for screen, expected in cases:
            with self.subTest(screen=screen):
                self.assertIs(busy.classify_pane(screen, profile, LIMIT), expected)

    def test_footer_lines_and_echo_patterns_are_configurable(self):
        root = support.scratch(self)
        inline = {"prompt_patterns": ["^>> ?(?P<typed>.*)$"], "busy_patterns": ["working"],
                  "echo_patterns": ["^said: "], "footer_lines": 1}
        try:
            config = support.make_config(root, profile={"name": "p"}, profiles={"p": inline})
        except cfgmod.ConfigError as exc:
            self.fail("footer_lines and echo_patterns are refused: %s" % exc)
        self.assertEqual((config.profile.footer_lines, len(config.profile.echo)), (1, 1))
        self.assertIs(busy.classify_pane("working\n>> \n", config.profile, LIMIT), BUSY)
        self.assertIs(busy.classify_pane("working\nline\n>> \n", config.profile, LIMIT), IDLE)
        self.assertIs(busy.classify_pane("said: working\n>> \n", config.profile, LIMIT), IDLE)
        self.assertIs(busy.classify_pane(">> \nworking\n", config.profile, LIMIT), BUSY)
        self.assertIs(busy.classify_pane(">> \nsaid: working\n", config.profile, LIMIT), IDLE)

    def test_footer_and_echo_config_errors(self):
        root = support.scratch(self)
        cases = (
            ("profiles.p.footer_lines must be a whole number between 0 and 50", {"footer_lines": 51}),
            ("profiles.p.footer_lines must be a whole number between 0 and 50", {"footer_lines": -1}),
            ("profiles.p.footer_lines must be a whole number between 0 and 50", {"footer_lines": True}),
            ("profiles.p.echo_patterns[0] is not a valid regular expression", {"echo_patterns": ["("]}),
            ("profiles.p.echo_patterns must be a list of strings", {"echo_patterns": "^> "}),
        )
        for message, extra in cases:
            with self.subTest(message=message):
                path = support.write_config(root, support.document(
                    root, profile={"name": "p"}, profiles={"p": {"prompt_patterns": ["x"], **extra}}))
                try:
                    cfgmod.load_config(path)
                except cfgmod.ConfigError as exc:
                    self.assertEqual(str(exc), "config error: " + message)
                else:
                    self.fail("accepted %r" % (extra,))


if __name__ == "__main__":
    unittest.main()
