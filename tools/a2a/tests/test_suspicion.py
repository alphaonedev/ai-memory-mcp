"""The suspicion detector names the reason a text is withheld from triage (#10784 class C).

decision: normalise-then-match with one linear pass per step and no regular expression, over patterns applied to raw
text, because raw-text patterns missed every encoded or split form in review round 3 and one of them ran in quadratic
time. The ratchet below forbids a regular-expression engine in the detector module (the choice over parsing each
pattern with re._parser: with no pattern there is no backtracking class left to audit).

Every expected value below is written out by hand: the vocabulary, the look-alike table, the step names, the exact
reason of each row. Nothing is computed from the module under test. The reason is checked exactly, so a mutant that
drops one step or one vocabulary group turns its rows red even when a later rule would still catch the text.
"""

import ast
import time
import unittest
from pathlib import Path

from a2alib import suspicion

BIG = 200_000
CEILING_SECS = 3.0
DETECTOR_SOURCE = Path(suspicion.__file__)
VALUE = "x9"  # a two-character value: only the indicator next to it can make a text suspicious

# The vocabulary, written out (folded, accents removed).
EXPECTED_VOCABULARY = {
    "password": ("password", "passwd", "passphrase", "passcode", "passwort", "kennwort", "passord", "paswoord"),
    "secret": ("secret", "token", "credential", "bearer", "apikey", "accesskey", "privatekey", "authoriz", "cookie",
               "sessionid", "sessid", "jwt"),
    "foreign": ("motdepasse", "contrasena", "contrasenya", "senha", "wachtwoord", "losenord", "sifre", "salasana",
                "heslo", "haslo", "lozinka", "jelszo", "geslo", "adgangskode", "parola", "parool", "slaptazodis",
                "kodeord", "salasona", "lykilord"),
    "non-latin": ("\u043f\u0430\u0440\u043e\u043b", "\u30d1\u30b9\u30ef\u30fc\u30c9", "\u6697\u8a3c\u756a\u53f7",
                  "\u5bc6\u7801", "\u5bc6\u78bc", "\ube44\ubc00\ubc88\ud638", "\u03ba\u03c9\u03b4\u03b9\u03ba",
                  "\u05e1\u05d9\u05e1\u05de", "\u0643\u0644\u0645\u0629 \u0627\u0644\u0645\u0631\u0648\u0631",
                  "\u0643\u0644\u0645\u0647 \u0639\u0628\u0648\u0631", "\u092a\u093e\u0938\u0935\u0930\u094d\u0921",
                  "\u0e23\u0e2b\u0e31\u0e2a\u0e1c\u0e48\u0e32\u0e19"),
    "phrase": ("mnemonic", "seed phrase", "seed words", "recovery phrase", "recovery words", "recovery code",
               "backup code", "secret phrase", "mot de passe"),
    "code": ("pin", "otp", "totp", "hotp", "mfa", "tfa", "tan"),
    "short": ("pass", "passe", "pw", "pwd", "key", "auth", "cred", "creds", "sid", "sig", "clave", "psk", "mdp"),
    "login": ("login", "logon", "signin", "user", "username"),
    "armour": ("pgp", "openssh"),
}
EXPECTED_SHORT_FLAG_LETTERS = "puH"
EXPECTED_CREDENTIAL_FLAGS = {"user", "pass", "password", "passwd", "header", "token", "secret", "key", "api-key",
                             "apikey", "auth", "cookie", "pin", "otp", "credentials", "client-secret"}
EXPECTED_KEY_PREFIXES = ("AKIA", "ASIA", "AIza", "ghp_", "gho_", "ghs_", "ghu_", "ghr_", "github_pat_", "glpat-",
                         "xoxb-", "xoxp-", "xoxa-", "xoxs-", "sk-", "sk_live_", "rk_live_")
EXPECTED_STEPS = ("decode", "invisible", "marks", "confusables", "join_lines", "join_letters")
EXPECTED_REASONS = ("undecodable", "oversize", "depth", "timeout", "word", "armour", "mixed", "flag", "userinfo",
                    "prefix", "run")

# The look-alike table, written out: each source string maps letter by letter to the target string; the last group
# maps one letter to two.
EXPECTED_CONFUSABLES = (
    ("\u0430\u0432\u0435\u0451\u043a\u043c\u043d\u043e\u0440\u0441\u0442\u0443\u0445\u0455\u0456\u0457\u0458\u0501"
     "\u051b\u051d\u04bb\u04cf\u044c", "abeekmhopctyxsiijdqwhlb"),
    ("\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0423\u0425\u0405\u0406\u0408", "abekmhopctyxsij"),
    ("\u03b1\u03b2\u03b5\u03b7\u03b9\u03ba\u03bd\u03bf\u03c1\u03c4\u03c5\u03c7\u03c9\u03f2\u03f3\u03bc",
     "abenikvoptuxwcju"),
    ("\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7", "abezhikmnoptyx"),
    ("\u0131\u0142\u0141\u00f8\u00d8\u0111\u0110\u0127\u019a\u0251\u0261\u0269\u00f0", "illooddhlagid"),
    ("\u1d00\u0299\u1d04\u1d05\u1d07\ua730\u0262\u029c\u026a\u1d0a\u1d0b\u029f\u1d0d\u0274\u1d0f\u1d18\u0280\ua731"
     "\u1d1b\u1d1c\u1d20\u1d21\u028f\u1d22", "abcdefghijklmnoprstuvwyz"),
)
EXPECTED_DOUBLE_CONFUSABLES = {"\u00df": "ss", "\u00e6": "ae", "\u00c6": "ae", "\u0153": "oe", "\u0152": "oe",
                               "\u00fe": "th"}

# Each row: the text and the exact reason (None: clean).
REASON_ROWS = (
    # undecodable: not a str, or not valid Unicode
    (b"password", "undecodable"),
    (None, "undecodable"),
    (42, "undecodable"),
    ("ok \ud800 fine", "undecodable"),
    # depth: still changing after the last decode pass
    ("&amp;amp;amp;amp;amp;", "depth"),
    ("%252525252541", "depth"),
    ("&amp;amp;lt;", None),
    ("&amp;amp;amp;lt;", "depth"),
    # word: unambiguous words anywhere in a token
    ("password: " + VALUE, "word"),
    ("the password policy changed today", "word"),
    ("Passwort", "word"),
    ("TOKEN", "word"),
    ("client_secret", "word"),
    ("apiKey=" + VALUE, "word"),
    ("x-auth-token: " + VALUE, "word"),
    ("p4ssw0rd: " + VALUE, "word"),
    ("$ecret " + VALUE, "word"),
    ("seed phrase: abandon ability able", "word"),
    ("mot de passe: " + VALUE, "word"),
    ("\u043f\u0430\u0440\u043e\u043b\u044c", "word"),
    ("\u30d1\u30b9\u30ef\u30fc\u30c9", "word"),
    ("\u5bc6 \u7801", "word"),
    # word: short words need a value next to them
    ("pin: 4821", "word"),
    ("the pin is 4821", "word"),
    ("pin the dependency to 1.2.3", None),
    ("pass the salt", None),
    ("tests pass locally: 280 OK", None),
    ("pass " + VALUE, "word"),
    ("mfa code 482913", "word"),
    ("login alice " + VALUE, "word"),
    ("login page renders fast", None),
    ("user count is 42", "word"),
    ("userKey=" + VALUE, "word"),
    ("the key insight is caching", None),
    ("two reviewers agreed on the design", None),
    # armour
    ("-----BEGIN RSA PRIVATE KEY-----", "armour"),
    ("--- --\nBEGIN", "armour"),
    ("- - - - -", "armour"),
    ("BEGIN PGP MESSAGE", "armour"),
    ("an OpenSSH key", "armour"),
    ("a --- b -- c", None),
    # mixed: a look-alike the table does not map, beside an ASCII letter; or a word made only of look-alikes
    ("x\u0444y", "mixed"),
    ("build \u0444ix", "mixed"),
    ("\u0391\u03a5\u03a4\u0397 " + VALUE, "mixed"),
    ("\u039a\u0395\u03a5", "mixed"),
    ("\u03bb\u03cc\u03b3\u03bf\u03c2", "mixed"),
    ("caf\u00e9 au lait", None),
    ("na\u00efve r\u00e9sum\u00e9", None),
    # flag
    ("mysql -pHx7q2", "flag"),
    ("curl -u bob", "flag"),
    ("curl -H 'X-Trace: on'", "flag"),
    ("--header x", "flag"),
    ("--user bob", "flag"),
    ("mkdir -p done", "flag"),
    ("--password=" + VALUE, "word"),
    ("ls -l and -x", None),
    # userinfo
    ("https://bob:" + VALUE + "@host.example/x", "userinfo"),
    ("bob:" + VALUE + "@host.example", "userinfo"),
    ("ftp://bob@host.example", "userinfo"),
    ("mail bob@example.com about it", None),
    ("see https://example.com/pkg@v1.2", None),
    ("see /home/user/project/x@2 for it", None),
    # prefix
    ("id AKIAABCDEFGHIJKLMNOP", "prefix"),
    ("ghp_abcdefghijklmnop", "prefix"),
    ("use sk-abcdefghijklmnop now", "prefix"),
    ("task-abcdefghijklmnop", None),
    ("AKIA is a prefix", None),
    # run
    ("Zq7Wv3Kp9Lm2Xr8Tn4Yb", "run"),
    ("data=QUtJQUlPU0ZPRE5ON0VYQU1QTEU", "run"),
    ("deploy with Hx7q2Lm9Pz4Kw", "run"),
    ("head 6b239a11653f6c04ece55d3210aa36509f16cf34", None),
    ("PostgresStore2 refactor landed", None),
    ("branch fix/10784-a2a-tools-core pushed", None),
    ("a" * 300, None),
    # clean
    ("build green", None),
    ("at 12:30 the build ran", None),
    ("ratio 3:1 and a=b", None),
    ("", None),
)

# The documented limits (README, "What the detector cannot catch"), one row each: every one is let through. A change
# that catches one of them updates the README with it.
LIMIT_ROWS = (
    ("bare-short-value", "use Hx7q2 for it"),
    ("bare-one-case-value", "use zq7wv3kp9lm2xr8tn4yb for it"),
    ("bare-hex-value", "use 6b239a11653f6c04ece55d3210aa365 for it"),
    ("bare-generated-under-ten", "use Hx7q2Lm9P for it"),
    ("short-word-plain-value", "pass hunter"),
    ("seed-phrase-no-word", "abandon ability able about above absent"),
    ("rot13-whole-message", "cnffjbeq uhagre"),
    ("language-not-in-table", "nenosiri hunter"),
    ("unmapped-look-alikes", "\u13e2\u13aa\u13da\u13da\u13d4\u13be\u13d2\u13a0 hunter"),  # Cherokee letters
)
# Once a documented limit (round-4 self-review): a short word spaced two letters at a time is joined and caught.
TWO_LETTER_ROWS = ("p w: hunter", "p w = hunter", "p.w: hunter", "p-w: Hx7q2", "use p w 4821 now", "s i d=Hx7q2")
# Found with the rows above: a short word, then ':' or '=' as its own token, then a plain value.
SPACED_MARK_ROWS = ("pw = hunter", "pass : hunter", "pin =hunter", "key = hunter", "otp := hunter")

# Hand-written indicator phrases, each with the word the step transforms written apart: (word, rest). Each phrase
# is suspicious as written; each transform below must leave it suspicious for the word, with the exact reason word.
STEP_PHRASES = (
    ("pin", ": 4821"), ("pin", " 4821"), ("otp", " 482913"), ("otp", ": 482913"), ("totp", " 482913"),
    ("mfa", " code 482913"), ("tfa", ": 4821"), ("tan", " 4821"), ("pass", ": 4821"), ("pass", " 4821"),
    ("pwd", "=" + VALUE), ("passcode", ": " + VALUE), ("key", ": " + VALUE), ("auth", ": " + VALUE),
    ("cred", "=" + VALUE), ("creds", ": " + VALUE), ("sid", "=" + VALUE), ("psk", ": " + VALUE),
    ("login", " alice " + VALUE), ("user", ": bob9"), ("password", "=" + VALUE), ("token", " " + VALUE),
)
# Look-alike letters, test-local: one per Latin letter the phrases use.
LOOKALIKE = {"a": "\u0430", "c": "\u0441", "e": "\u0435", "i": "\u0456", "k": "\u043a", "o": "\u043e",
             "p": "\u0440", "s": "\u0455", "t": "\u0442", "u": "\u03c5", "w": "\u051d", "y": "\u0443",
             "d": "\u0501", "n": "\u03b7", "r": "\u0280", "l": "\u04cf", "m": "\u1d0d", "f": "\ua730",
             "g": "\u0262", "h": "\u04bb"}


def percent(word):
    return "".join("%%%02x" % ord(char) for char in word)


def double_percent(word):
    return "".join("%%25%02x" % ord(char) for char in word)


def entity_decimal(word):
    return "".join("&#%d;" % ord(char) for char in word)


def entity_hex(word):
    return "".join("&#x%x;" % ord(char) for char in word)


def entity_no_semicolon(word):
    return "".join("&#%d" % ord(char) for char in word)


def fullwidth(word):
    return "".join(chr(ord(char) + 0xFEE0) for char in word)


def between(separator):
    return lambda word: separator.join(word)


def marked(word):
    return "".join(char + "\u0336" for char in word)


def acute(word):
    return "".join(char + "\u0301" for char in word)


def lookalike_first(word):
    return LOOKALIKE[word[0]] + word[1:]


def lookalike_all(word):
    return "".join(LOOKALIKE[char] for char in word)


def split_line(word):
    return word[:1] + "\n" + word[1:]


def split_crlf(word):
    return word[:1] + "\r\n" + word[1:]


def wrap_hyphen(word):
    return word[:1] + "-\n" + word[1:]


def upper_every_other(word):
    return "".join(char.upper() if index % 2 else char for index, char in enumerate(word))


# Transforms grouped by the normalisation step that undoes them.
STEP_TRANSFORMS = {
    "decode": (percent, double_percent, entity_decimal, entity_hex, entity_no_semicolon, fullwidth),
    "invisible": (between("\u200b"), between("\u200d"), between("\u00ad"), between("\u2060"), between("\ufeff"),
                  between("\x00"), between("\u202e")),
    "marks": (marked, acute),
    "confusables": (lookalike_first,),
    "join_lines": (split_line, split_crlf, wrap_hyphen),
    "join_letters": (between(" "), between("."), between("-"), between("_"), between("\u00b7")),
}
# The reviewer's spaced and alternating-case forms go through no special step: words are compared folded.
PLAIN_TRANSFORMS = (upper_every_other, str.upper)


def phrases(transform):
    return [transform(word) + rest for word, rest in STEP_PHRASES]


def forbidden_imports(source):
    """The names of regular-expression or dynamic-import constructs in one module's source."""
    found = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found += [alias.name for alias in node.names if alias.name.split(".")[0] in FORBIDDEN_MODULES]
        elif isinstance(node, ast.ImportFrom):
            if (node.module or "").split(".")[0] in FORBIDDEN_MODULES:
                found.append(node.module)
        elif isinstance(node, ast.Name) and node.id in FORBIDDEN_NAMES:
            found.append(node.id)
        elif isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_NAMES:
            found.append(node.attr)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in FORBIDDEN_MODULES:
            found.append(node.value)
    return found


FORBIDDEN_MODULES = frozenset(("re", "regex", "sre_compile", "sre_parse", "_sre", "fnmatch", "glob", "importlib"))
FORBIDDEN_NAMES = frozenset(("__import__", "import_module", "eval", "exec", "compile"))
# One mutant per form a regular expression can enter the module in.
RATCHET_MUTANTS = (
    "import re\n",
    "import re as r\n",
    "from re import compile\n",
    "from re import compile as c\n",
    "import regex\n",
    "import sre_parse\n",
    "import fnmatch\n",
    "x = __import__('re')\n",
    "import importlib\nx = importlib.import_module('re')\n",
    "x = eval('1')\n",
    "x = compile('1', 'f', 'eval')\n",
    "MODULE = 're'\n",
)

# Detector character classes for the generated corpus: every ordered pair repeated to BIG characters.
CORPUS_CLASSES = ("a", "B", "7", " ", "\n", "-", ".", ":", "=", "@", "/", "%", "&", "\u200b", "\u0301", "\u0430")
# The reviewer's round-3 units and others shaped to make a step rescan.
CORPUS_UNITS = (".-ua", ".-u", "/-u", ".--user", "\ufb03", "\uac00", "a://", "%7", "&#", "&amp;", "%25", "aB1",
                "p ", "a.", " -u", "-----", "AKIA", "sk-", "&#x70", "pass ", "pin 1 ", "a\n", "a-\n", "\u0391\u03a5")


class ReasonTableTest(unittest.TestCase):
    def test_reasons_are_the_written_ones(self):
        self.assertEqual(suspicion.REASONS, EXPECTED_REASONS)

    def test_every_row_gets_its_exact_reason(self):
        for text, expected in REASON_ROWS:
            with self.subTest(text=ascii(text)[:60]):
                self.assertEqual(suspicion.reason(text), expected)

    def test_every_reason_but_oversize_and_timeout_has_a_row(self):
        covered = {expected for _text, expected in REASON_ROWS}
        self.assertEqual(set(EXPECTED_REASONS) - covered, {"oversize", "timeout"})

    def test_the_documented_limits_are_let_through(self):
        for name, text in LIMIT_ROWS:
            with self.subTest(name=name):
                self.assertIsNone(suspicion.reason(text))

    def test_a_word_spaced_two_letters_at_a_time_is_caught(self):
        for text in TWO_LETTER_ROWS + SPACED_MARK_ROWS:
            with self.subTest(text=text):
                self.assertEqual(suspicion.reason(text), "word")


class TableTest(unittest.TestCase):
    def test_vocabulary_is_the_written_one(self):
        self.assertEqual(suspicion.VOCABULARY, EXPECTED_VOCABULARY)

    def test_flag_and_prefix_tables_are_the_written_ones(self):
        self.assertEqual(suspicion.SHORT_FLAG_LETTERS, EXPECTED_SHORT_FLAG_LETTERS)
        self.assertEqual(set(suspicion.CREDENTIAL_FLAGS), EXPECTED_CREDENTIAL_FLAGS)
        self.assertEqual(suspicion.KEY_PREFIXES, EXPECTED_KEY_PREFIXES)

    def test_confusables_are_the_written_ones(self):
        expected = dict(EXPECTED_DOUBLE_CONFUSABLES)
        for sources, targets in EXPECTED_CONFUSABLES:
            self.assertEqual(len(sources), len(targets), sources)
            expected.update(zip(sources, targets))
        self.assertEqual(suspicion.CONFUSABLES, expected)

    def test_steps_are_the_written_ones_in_order(self):
        self.assertEqual(tuple(step.__name__ for step in suspicion.STEPS), EXPECTED_STEPS)

    def test_every_vocabulary_word_is_found_with_a_value(self):
        for group, words in EXPECTED_VOCABULARY.items():
            for word in words:
                expected = "armour" if group == "armour" else "word"
                for text in (word + ": " + VALUE, "note " + word.upper() + "=" + VALUE + " (rotated)"):
                    with self.subTest(group=group, text=ascii(text)):
                        self.assertEqual(suspicion.reason(text), expected)


class NormalisationStepTest(unittest.TestCase):
    def test_every_phrase_is_suspicious_as_written(self):
        for text in phrases(str):
            with self.subTest(text=text):
                self.assertEqual(suspicion.reason(text), "word")

    def test_each_step_undoes_its_transforms(self):
        for step, transforms in STEP_TRANSFORMS.items():
            forms = [text for transform in transforms for text in phrases(transform)]
            self.assertGreaterEqual(len(forms), 20, step)
            for text in forms:
                with self.subTest(step=step, text=ascii(text)[:70]):
                    self.assertEqual(suspicion.reason(text), "word")

    def test_case_changes_need_no_step(self):
        for transform in PLAIN_TRANSFORMS:
            for text in phrases(transform):
                with self.subTest(text=text):
                    self.assertEqual(suspicion.reason(text), "word")

    def test_a_word_wholly_in_look_alikes_is_withheld(self):
        for text in phrases(lookalike_all):
            with self.subTest(text=ascii(text)[:70]):
                self.assertIsNotNone(suspicion.reason(text))

    def test_transformed_phrases_stay_suspicious_inside_ordinary_text(self):
        for transforms in STEP_TRANSFORMS.values():
            for transform in transforms:
                for text in phrases(transform)[:3]:
                    with self.subTest(text=ascii(text)[:70]):
                        self.assertEqual(suspicion.reason("status: ok\nnote " + text + " (rotated)"), "word")


class FailClosedTest(unittest.TestCase):
    def test_oversize_input_is_withheld(self):
        self.assertEqual(suspicion.reason("a" * (suspicion.MAX_TEXT_CHARS + 1)), "oversize")
        self.assertIsNone(suspicion.reason("a" * suspicion.MAX_TEXT_CHARS))

    def test_input_that_expands_past_the_bound_is_withheld(self):
        self.assertEqual(suspicion.reason("\ufdfa" * (suspicion.MAX_TEXT_CHARS // 4)), "oversize")

    def test_a_check_past_its_budget_is_withheld(self):
        ticks = iter((0.0, suspicion.BUDGET_SECS + 1.0))
        self.assertEqual(suspicion.reason("build green", clock=lambda: next(ticks, 1e9)), "timeout")

    def test_decode_depth_is_bounded(self):
        self.assertEqual(suspicion.MAX_DECODE_PASSES, 4)
        # Each "amp;" is one more pass; a text still changing on the last allowed pass is withheld.
        self.assertIsNone(suspicion.reason("&amp;" + "amp;" + "lt;"))
        self.assertEqual(suspicion.reason("&amp;" + "amp;" * 2 + "lt;"), "depth")


class NoRegularExpressionRatchetTest(unittest.TestCase):
    def test_the_detector_imports_no_regular_expression_engine(self):
        self.assertEqual(forbidden_imports(DETECTOR_SOURCE.read_text(encoding="utf-8")), [])

    def test_every_mutant_form_is_caught(self):
        for mutant in RATCHET_MUTANTS:
            with self.subTest(mutant=mutant):
                self.assertNotEqual(forbidden_imports(DETECTOR_SOURCE.read_text(encoding="utf-8") + mutant), [])


class LinearTimeTest(unittest.TestCase):
    def assert_fast(self, text):
        started = time.monotonic()
        suspicion.reason(text)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, CEILING_SECS, "%s took %.2f s" % (ascii(text[:12]), elapsed))

    def test_every_pair_of_character_classes(self):
        for first in CORPUS_CLASSES:
            for second in CORPUS_CLASSES:
                with self.subTest(first=ascii(first), second=ascii(second)):
                    self.assert_fast((first + second) * (BIG // 2))

    def test_reviewer_units_and_rescan_shapes(self):
        for unit in CORPUS_UNITS:
            with self.subTest(unit=ascii(unit)):
                self.assert_fast(unit * (BIG // len(unit)))


if __name__ == "__main__":
    unittest.main()
