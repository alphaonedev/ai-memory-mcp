"""The suspicion detector names the reason a text is withheld from triage (#10784 class C).

Every row below is written out by hand: the text and the exact reason the detector must give, or None for clean.
The reason is checked exactly so a mutant that drops one indicator, or the normalisation step, turns a row red even
when a later check would still have caught the text for another reason.
"""

import time
import unittest

from a2alib import suspicion

BIG = 200_000
CEILING_SECS = 2.0

REASONS = (
    # undecodable: not a str, or not valid Unicode
    (b"password", suspicion.UNDECODABLE),
    (None, suspicion.UNDECODABLE),
    ("ok \ud800 fine", suspicion.UNDECODABLE),
    # look-alike: a letter or digit outside ASCII survives normalisation
    ("\u0440\u0430ss", suspicion.LOOKALIKE),
    ("\u0391\u03a5\u03a4\u0397", suspicion.LOOKALIKE),
    ("build \u0661\u0662 ok", suspicion.LOOKALIKE),
    # word: each credential word, plain and disguised
    ("pass", suspicion.WORD),
    ("pwd", suspicion.WORD),
    ("token", suspicion.WORD),
    ("secret", suspicion.WORD),
    ("key", suspicion.WORD),
    ("auth", suspicion.WORD),
    ("cred", suspicion.WORD),
    ("bearer", suspicion.WORD),
    ("basic", suspicion.WORD),
    ("cookie", suspicion.WORD),
    ("session", suspicion.WORD),
    ("sig", suspicion.WORD),
    ("PaSsWoRd", suspicion.WORD),
    ("\uff50\uff41\uff53\uff53", suspicion.WORD),
    ("pa\u200bss", suspicion.WORD),
    ("pa\u00adss", suspicion.WORD),
    ("p-a-s-s", suspicion.WORD),
    ("p.w.d", suspicion.WORD),
    ("p a s s w o r d", suspicion.WORD),
    ("to\u0301ken", suspicion.WORD),
    ("T\u0336O\u0336K\u0336E\u0336N\u0336", suspicion.WORD),
    ("\u1d40\u1d3c\u1d37\u1d31\u1d3a", suspicion.WORD),
    ("x-api-key: v", suspicion.WORD),
    ("Authorization: v", suspicion.WORD),
    # armour: an armour word, or five dashes once whitespace is gone
    ("begin", suspicion.ARMOUR),
    ("pgp", suspicion.ARMOUR),
    ("private", suspicion.ARMOUR),
    ("-----", suspicion.ARMOUR),
    ("--- --", suspicion.ARMOUR),
    ("---\n--", suspicion.ARMOUR),
    # flag: a command-line flag that carries a user, password or header
    ("curl -u v", suspicion.FLAG),
    ("curl --user v", suspicion.FLAG),
    ("curl -H v", suspicion.FLAG),
    ("curl --header v", suspicion.FLAG),
    ("mysql -p v", suspicion.FLAG),
    ("curl -ualice:v", suspicion.FLAG),
    # userinfo: an @ inside a URL authority, or user:secret@host
    ("https://alice:v@example.com/", suspicion.USERINFO),
    ("ftp://alice@example.com", suspicion.USERINFO),
    ("alice:v@example.com", suspicion.USERINFO),
    # run: 20 characters from the base64, URL-safe or hex alphabets
    ("a" * 20, suspicion.RUN),
    ("Zq7Wv3Kp9Lm2Xr8Tn4Yb", suspicion.RUN),
    ("0123456789abcdef0123", suspicion.RUN),
    ("ab+/cd_-ef==gh12ij34", suspicion.RUN),
    # clean
    ("", None),
    ("build green", None),
    ("a" * 19, None),
    ("merged into release/v1.0.0 at 1f189a3c", None),
    ("see https://example.com/pkg@v1.2", None),
    ("mail alice@example.com", None),
    ("ratio 3:1 and a=b", None),
    ("-- --", None),
    ("make -j 6", None),
    ("caf\u00e9 opened", None),
)


class ReasonTableTest(unittest.TestCase):
    """Each hand-written row gives its exact reason."""

    def test_table_covers_every_reason(self):
        expected = {suspicion.UNDECODABLE, suspicion.LOOKALIKE, suspicion.WORD, suspicion.ARMOUR, suspicion.FLAG,
                    suspicion.USERINFO, suspicion.RUN, None}
        self.assertEqual({row[1] for row in REASONS}, expected)

    def test_reasons(self):
        for text, expected in REASONS:
            with self.subTest(text=text):
                self.assertEqual(suspicion.reason(text), expected)

    def test_reason_names(self):
        self.assertEqual((suspicion.UNDECODABLE, suspicion.LOOKALIKE, suspicion.WORD, suspicion.ARMOUR,
                          suspicion.FLAG, suspicion.USERINFO, suspicion.RUN),
                         ("undecodable", "look-alike", "word", "armour", "flag", "userinfo", "run"))


class LinearTimeTest(unittest.TestCase):
    """Each check is one pass: 200K-character inputs aimed at each step finish under the ceiling."""

    def test_pathological(self):
        corpus = ("a " * (BIG // 2), "p " * (BIG // 2), "-" * BIG, "- " * (BIG // 2), "@:" * (BIG // 2),
                  "a:" * (BIG // 2), "://" * (BIG // 3), "\u0301" * BIG, "\u200b" * BIG, "x" * BIG, "x " * BIG,
                  " -u" * (BIG // 3), "-u" * (BIG // 2), "ab" * (BIG // 2) + "\ud800")
        for text in corpus:
            with self.subTest(head=text[:12]):
                started = time.monotonic()
                suspicion.reason(text)
                self.assertLess(time.monotonic() - started, CEILING_SECS)


if __name__ == "__main__":
    unittest.main()
