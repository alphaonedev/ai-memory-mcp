"""Triage withholds on suspicion (#10784 class C): a body that may hold a credential never reaches a triage hook.

The rule is withhold, not mask: before any hook runs, the title and content are checked by a deliberately broad
detector (a2alib.suspicion: normalise, then match). A suspicious message is not triaged: it is delivered as an action,
with the reason "triage: withheld (suspicion)". It is never dropped, digested or logged as noise.

Every expected outcome below is written out by hand. "withheld" means the hook never ran and the message is
delivered; "triaged" means the hook ran. Over-withholding is accepted (the message is still delivered at once); a
miss on a form with an indicator word, a credential flag or armour is not. The hook in these tests always answers
noise with full confidence, so a missed withhold would drop the message into the noise log.
"""

import json
import time
import unittest
from pathlib import Path

from a2alib import memory, proc, triage

from tests import support
from tests import test_deliver as deliver_tests

HOOK_COMMAND = ["triage-hook"]
JEV_COMMAND = ["jev-classify"]
NOISE_ANSWER = b'{"choice": "noise", "confidence": 0.99}'
JEV_NOISE_ANSWER = b'{"cls": {"choice": "noise", "probabilities": {"noise": 0.99}}}'
WITHHELD_DECISION = ("deliver", "triage: withheld (suspicion)")
TRIAGED_DECISION = ("noise", "noise p=0.99")
WITHHELD = "withheld"
TRIAGED = "triaged"
V = "Zq7Wv3Kp9Lm2Xr8Tn4Yb"  # the round-2 probe value (20 characters)
S = "Zq8vR2xK7pL4w"  # the round-1 table value (13 characters)
SHORT = "hunter2x"  # a short value: only the structure around it can make it suspicious
R3 = "Hx7q2"  # the round-3 probe value (5 characters): only an indicator can catch it
M = "Hx7q2Lm9Pz4Kw"  # round 3, 13 characters
M19 = "Hx7q2Lm9Pz4KwRt5Yb8"  # round 3, 19 characters
CEILING_SECS = 2.0
BIG = 200_000

# The 36 forms of the round-2 probe. The 16 the round-2 masker missed are marked.
PROBE_FORMS = (
    ("escaped-json", '{\\"token\\": \\"%s\\"}', True),
    ("escaped-json-pw", '"{\\"password\\":\\"%s\\"}"', True),
    ("nested-json", '{"auth": {"token": "%s"}}', False),
    ("nested-json-deep", '{"a":{"b":{"client_secret":"%s"}}}', False),
    ("mixed-case", "PassWord=%s", False),
    ("upper-dash", "API-KEY: %s", False),
    ("x-auth-token", "x-auth-token: %s", False),
    ("aws", "AWS_SECRET_ACCESS_KEY=%s", False),
    ("escaped-quote-in-value", 'password="ab\\"cd%s"', False),
    ("multiline-quoted", 'password="line1\n%s"', False),
    ("yaml-block", "password: |\n  %s", True),
    ("yaml-next-line", "password:\n  %s", True),
    ("pem-crlf", "-----BEGIN RSA PRIVATE KEY-----\r\nMII%s\r\n-----END RSA PRIVATE KEY-----", False),
    ("pem-split-header", "-----BEGIN RSA PRIVATE\r\n KEY-----\r\nMII%s\r\n-----END RSA PRIVATE KEY-----", True),
    ("pgp-armour", "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQOY%s\n-----END PGP PRIVATE KEY BLOCK-----", True),
    ("pct-userinfo", "https://al%%40ice:%s%%3A@example.com/x", False),
    ("userinfo-no-scheme-slash", "postgres://u:%s@db.example.com:5432/d", False),
    ("header-fold", "Authorization: Basic\r\n %s", True),
    ("header-fold-lf", "Authorization:\n Bearer %s", True),
    ("basic", "Authorization: Basic %s", False),
    ("cookie-3", "Cookie: a=1; b=2; session=%s", False),
    ("flag-space", "--token %s", True),
    ("flag-pw-space", "--password %s", True),
    ("curl-u", "curl -u alice:%s https://example.com", True),
    ("ruby-arrow", "'password' => '%s'", True),
    ("pass-key", "pass=%s", True),
    ("xml", "<password>%s</password>", True),
    ("go-assign", 'token := "%s"', True),
    ("export", "export GITHUB_TOKEN=%s", False),
    ("query", "https://example.com/cb?access_token=%s&x=1", False),
    ("proxy-auth", "Proxy-Authorization: Basic %s", False),
    ("digest", 'Authorization: Digest username="u", realm="r", response="%s"', False),
    ("json-space-colon", '"token" : "%s"', False),
    ("unicode-key", "p\u00e4ssword=%s", True),
    ("tab-sep", "password\t=\t%s", False),
    ("base64-innocuous", "data=QUtJQUlPU0ZPRE5ON0VYQU1QTEU%s", False),
)
PROBE_MISSED = ("escaped-json", "escaped-json-pw", "yaml-block", "yaml-next-line", "pem-split-header", "pgp-armour",
                "header-fold", "header-fold-lf", "flag-space", "flag-pw-space", "curl-u", "ruby-arrow", "pass-key",
                "xml", "go-assign", "unicode-key")
# The value alone is an encoded run; the other forms are withheld with a short value too, on their structure.
RUN_ONLY_FORMS = ("base64-innocuous",)

# The 22 round-3 misses (review N-r3-2), each with an indicator word, written out.
ROUND_THREE_MISSES = (
    "to\nken: " + R3, "access_to-\nken=" + R3, "se\ncret: " + R3, "client_se-\ncret=" + R3,
    "&#112;assword=" + R3, "&#x70;assword=" + R3, "%70%61%73%73%77%6f%72%64%3d" + R3,
    "PIN: 4821", "OTP: 482913", "MFA code 482913", "login alice " + M,
    "contrase\u00f1a: " + R3, "clave: " + R3, "senha: " + R3, "wachtwoord: " + R3, "Kennwort: " + R3,
    "l\u00f6senord: " + R3, "\u015fifre: " + R3, "salasana: " + R3, "heslo: " + R3, "parola: " + R3,
    "mysql -p" + R3,
)

# The 60 new forms of the round-3 probe, each with the outcome written out. One is triaged: a bare 5-character
# value with no indicator, flag or armour (README, "What the detector cannot catch").
ROUND_THREE_FORMS = (
    ("homoglyph-cyrillic-a", "p\u0430ssword=" + R3, WITHHELD),
    ("homoglyph-greek-omicron", "t\u03bfken=" + R3, WITHHELD),
    ("fullwidth-key", "\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44=" + R3, WITHHELD),
    ("fullwidth-colon", "token\uff1a" + R3, WITHHELD),
    ("math-bold", "\U0001d429\U0001d41a\U0001d42c\U0001d42c=" + R3, WITHHELD),
    ("zwsp-in-word", "to\u200bken=" + R3, WITHHELD),
    ("zwj-in-word", "sec\u200dret=" + R3, WITHHELD),
    ("soft-hyphen", "pass\u00adword " + R3, WITHHELD),
    ("word-joiner", "a\u2060uth " + R3, WITHHELD),
    ("bom-in-word", "to\ufeffken " + R3, WITHHELD),
    ("newline-split-pass", "pass\nword: " + R3, WITHHELD),
    ("newline-split-token", "to\nken: " + R3, WITHHELD),
    ("newline-split-secret", "se\ncret=" + R3, WITHHELD),
    ("hyphen-wrap-token", "access_to-\nken=" + R3, WITHHELD),
    ("hyphen-wrap-secret", "client_se-\ncret: " + R3, WITHHELD),
    ("crlf-split-auth", "Autho\r\nrization: Basic " + R3, WITHHELD),
    ("spaced-letters", "p a s s w o r d " + R3, WITHHELD),
    ("dotted-letters", "p.a.s.s.w.o.r.d=" + R3, WITHHELD),
    ("pct-encoded-eq", "password%3D" + R3, WITHHELD),
    ("pct-encoded-word", "%70%61%73%73%77%6f%72%64%3d" + R3, WITHHELD),
    ("pct-encoded-whole", "%70%61%73%73%77%6f%72%64%3d%68%75%6e%74%65%72%32", WITHHELD),
    ("html-entity-quotes", "&quot;password&quot;:&quot;" + R3 + "&quot;", WITHHELD),
    ("html-entity-letters", "&#112;assword=" + R3, WITHHELD),
    ("html-entity-hex", "&#x74;oken=" + R3, WITHHELD),
    ("pass-pin", "pass 4821", WITHHELD),
    ("pass-colon-pin", "pass: 4821", WITHHELD),
    ("passcode", "passcode 482913", WITHHELD),
    ("pin", "PIN: 4821", WITHHELD),
    ("otp", "otp 482913", WITHHELD),
    ("mfa-code", "mfa code 482913", WITHHELD),
    ("login", "login alice " + M, WITHHELD),
    ("12-run-with-word", "token " + M, WITHHELD),
    ("19-run-with-word", "secret " + M19, WITHHELD),
    ("de-passwort", "Passwort: " + R3, WITHHELD),
    ("fr-mot-de-passe", "mot de passe: " + R3, WITHHELD),
    ("es-contrasena", "contrase\u00f1a: " + R3, WITHHELD),
    ("es-clave", "clave: " + R3, WITHHELD),
    ("pt-senha", "senha: " + R3, WITHHELD),
    ("nl-wachtwoord", "wachtwoord: " + R3, WITHHELD),
    ("de-kennwort", "Kennwort: " + R3, WITHHELD),
    ("sv-losenord", "l\u00f6senord: " + R3, WITHHELD),
    ("tr-sifre", "\u015fifre: " + R3, WITHHELD),
    ("fi-salasana", "salasana: " + R3, WITHHELD),
    ("cs-heslo", "heslo: " + R3, WITHHELD),
    ("pl-haslo", "has\u0142o: " + R3, WITHHELD),
    ("ru-parol", "\u043f\u0430\u0440\u043e\u043b\u044c: " + R3, WITHHELD),
    ("ja-password", "\u30d1\u30b9\u30ef\u30fc\u30c9: " + R3, WITHHELD),
    ("it-parola", "parola d'ordine: " + R3, WITHHELD),
    ("mnemonic", "mnemonic: abandon ability able about above absent", WITHHELD),
    ("seed-phrase", "seed phrase: abandon ability able about above absent", WITHHELD),
    ("armour-split-dashes", "--- --\nBEGIN", WITHHELD),
    ("openssh", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl" + R3, WITHHELD),
    ("pem-dashes-only", "-----\n" + R3, WITHHELD),
    ("flag-p-attached", "mysql -p" + R3, WITHHELD),
    ("flag-password-eq", "--password=" + R3, WITHHELD),
    ("header-H", 'curl -H "X-Api-Key: ' + R3 + '"', WITHHELD),
    ("userinfo-no-scheme", "alice:" + R3 + "@host.example", WITHHELD),
    ("bare-12-run", "deploy with " + M, WITHHELD),
    ("bare-19-run", "deploy with " + M19, WITHHELD),
    ("bare-short", "use " + R3 + " for it", TRIAGED),
)

# The round-1 forms (the masker's table), each withheld whole.
ROUND_ONE_FORMS = (
    "access_token=%s" % S, "client_secret=%s" % S, "DB_PASSWORD=%s" % S, "AWS_SECRET_ACCESS_KEY=%s" % S,
    "aws_secret_access_key = %s" % S, '{"token": "%s"}' % S, '{"password":"%s"}' % S, '"refresh_token": "%s"' % S,
    "Authorization: Basic %s" % S, "password: '%s'" % S,
    "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE%s\n-----END OPENSSH PRIVATE KEY-----" % S,
    "Authorization: Bearer %s" % S, 'authorization: Digest username="u", response="%s"' % S,
    "Proxy-Authorization: Negotiate %s" % S, "X-Api-Key: %s" % S, "apiKey=%s" % S, "x-auth-token: %s" % S,
    "xAuthToken=%s" % S, "PASSWORD=%s" % S, "passwd=%s" % S, "pwd=%s" % S, "passphrase: %s" % S,
    "GITHUB_TOKEN=%s" % S, "private_key: %s" % S, "client.secret=%s" % S, "session_token=%s" % S,
    "id_token=%s" % S, "secret_key=%s" % S, 'db-password = "%s"' % S, "'api_key': '%s'" % S,
    "https://user:%s@host.example/x" % S, "postgres://admin:%s@db.example:5432/app" % S,
    "https://u:%s@x@host.example/" % S, "use Bearer %s here" % S, 'curl -H "Authorization: Bearer %s"' % S,
    "token=%s&user=bob" % S, "password=%s;user=bob" % S, '{"secret": "a\\"%s"}' % S, 'password: "%s and more' % S,
    "-----BEGIN RSA PRIVATE KEY----- %s" % S, "before -----BEGIN PRIVATE KEY----- %s -----END PRIVATE KEY----- after" % S,
    "key sk-%s0123456789 end" % S, "ghp_%s0123456789abcdef" % S, "id AKIAABCDEFGHIJKLMNOP", "cookie: session=%s" % S,
    "Set-Cookie: sid=%s" % S, "x=password=%s" % S, "export DB_PASSWORD=%s" % S, "password : %s" % S,
    'token: "%s"' % S, "dbpassword=%s" % S, "clientSecret: %s" % S, "(password=%s)" % S, "token_value=%s" % S,
    "session_id=%s" % S, "SESSION-ID: %s" % S, "private_key_pem: %s" % S,
    "{'Authorization': 'Bearer %s'}" % S,
)

# Disguised credential words: case, look-alike letters, separators inside the word, letters spaced out, text that
# is not plain decodable Unicode.
DISGUISED_FORMS = (
    "PaSsWoRd=%s" % SHORT,
    "\u0440\u0430ssword=%s" % SHORT,  # Cyrillic er and a
    "\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44=%s" % SHORT,  # fullwidth
    "pa\u200bss=%s" % SHORT,  # a zero-width space inside the word
    "pa\u00adss=%s" % SHORT,  # a soft hyphen inside the word
    "p-a-s-s=%s" % SHORT,
    "p.w.d: %s" % SHORT,
    "p a s s w o r d = %s" % SHORT,
    "T\u0336O\u0336K\u0336E\u0336N\u0336 %s" % SHORT,  # combining marks over the letters
    "to\u0301ken %s" % SHORT,
    "\u1d40\u1d3c\u1d37\u1d31\u1d3a %s" % SHORT,  # modifier letters that fold to TOKEN
    "ok \ud800 %s" % SHORT,  # a lone surrogate: not decodable
    "\u0391\u03a5\u03a4\u0397 %s" % SHORT,  # Greek capitals that look like AUTH
)

# Ordinary status messages, each with the outcome written out by hand: the 30 of the round-3 probe, then the 40 of
# round 2. 4 of 70 are withheld, a false-positive rate of 5.7 percent on this corpus (round 2: 13 of 40, 32.5
# percent): an indicator word as a word ("password policy", "bearer abc", "max_tokens") and "-p", a flag letter.
ORDINARY = (
    ("build green on release branch, merging next", TRIAGED),
    ("PR 1234 merged; closing issue 1200", TRIAGED),
    ("reviewer lane done, verdict LAND", TRIAGED),
    ("CI run 998877 is red on the clippy step", TRIAGED),
    ("please review the docs change when you have time", TRIAGED),
    ("deploy finished at 14:02 UTC", TRIAGED),
    ("rebased onto the chain tip, no conflicts", TRIAGED),
    ("tests pass locally: 280 OK", TRIAGED),
    ("disk on f2 is at 61 percent free", TRIAGED),
    ("the waiter timed out after 600 s; retrying", TRIAGED),
    ("started the nightly benchmark", TRIAGED),
    ("blocked on the migration lane, need a decision", TRIAGED),
    ("landed the README fix", TRIAGED),
    ("coverage went up by two points", TRIAGED),
    ("I am idle and ready for the next task", TRIAGED),
    ("the conductor asked for a status report", TRIAGED),
    ("please rerun the flaky test", TRIAGED),
    ("found a bug in the parser, filing an issue", TRIAGED),
    ("handoff file updated", TRIAGED),
    ("will checkpoint and clear after this", TRIAGED),
    ("the queue has three items", TRIAGED),
    ("issue 4567 needs a reproduction", TRIAGED),
    ("lint fixed, pushing now", TRIAGED),
    ("memory usage is stable", TRIAGED),
    ("the release notes draft is ready", TRIAGED),
    ("two reviewers agreed on the design", TRIAGED),
    ("the dashboard refresh completed", TRIAGED),
    ("the backup job finished without errors", TRIAGED),
    ("no new messages since noon", TRIAGED),
    ("the compiler upgrade is done", TRIAGED),
    ("build green on release branch", TRIAGED),
    ("PR 10796 ready for review", TRIAGED),
    ("tests passed: 412 of 412", TRIAGED),
    ("lane a2a-tools-10784 finished round 3", TRIAGED),
    ("merged into release/v1.0.0 at 1f189a3c", TRIAGED),
    ("head 6b239a11653f6c04ece55d3210aa36509f16cf34", TRIAGED),
    ("CI queued behind two runs", TRIAGED),
    ("disk at 61% on t9, pruning old targets", TRIAGED),
    ("review verdict LAND for PR 10790", TRIAGED),
    ("the doctor posture check is green", TRIAGED),
    ("waiting on the conductor", TRIAGED),
    ("rebased nothing; branch is fast-forward", TRIAGED),
    ("starting the delta review now", TRIAGED),
    ("blocked: need the design call", TRIAGED),
    ("checkpoint written to handoff file", TRIAGED),
    ("keyboard layout fixed in the docs", TRIAGED),
    ("author field shows the right name", TRIAGED),
    ("session ended cleanly", TRIAGED),
    ("update: 3 issues closed, 2 open", TRIAGED),
    ("memory store ok, recall ok", TRIAGED),
    ("fleet resource guard ran, all floors held", TRIAGED),
    ("see /home/user/project/tools/a2a for the files", TRIAGED),
    ("mail alice@example.com about it", TRIAGED),
    ("see https://example.com/pkg@v1.2", TRIAGED),
    ("at 12:30 the build ran", TRIAGED),
    ("the password policy changed today", WITHHELD),
    ("bearer abc", WITHHELD),
    ("rerun requested for the flaky job", TRIAGED),
    ("PG tier is up again", TRIAGED),
    ("coverage at 91.2 percent", TRIAGED),
    ("assigned to the hard coder lane", TRIAGED),
    ("no new findings in round two", TRIAGED),
    ("GA standard 3 still open", TRIAGED),
    ("codegraph index refreshed", TRIAGED),
    ("please look at the failing test", TRIAGED),
    ("status: ready, head: abc123", TRIAGED),
    ("mkdir -p done", WITHHELD),
    ("ratio 3:1 and a=b", TRIAGED),
    ("beginning the soak run", TRIAGED),
    ("max_tokens: 100", WITHHELD),
)
ORDINARY_COUNT = 70
ORDINARY_WITHHELD = 4

# Near misses: names that hold a credential word but no credential. Withheld by design (the word is enough).
NEAR_MISSES = (
    ("token_count: 5", WITHHELD),
    ("tokenizer: bpe", WITHHELD),
    ("secretName: db-creds", WITHHELD),
    ("pwd: /home/user/project", WITHHELD),
    ("keyboard: us", TRIAGED),
    ("pin the dependency to 1.2.3", TRIAGED),
    ("pass the salt", TRIAGED),
    ("the key insight is caching", TRIAGED),
    ("login page renders fast", TRIAGED),
    ("PostgresStore2 refactor landed", TRIAGED),
)

# 200K-character inputs shaped to make a scanner backtrack or rescan.
PATHOLOGICAL = (
    "a" * BIG, "password=" * (BIG // 9), "-----BEGIN " * (BIG // 11), "-----BEGIN PRIVATE KEY-----" + "-----END x" * (BIG // 10),
    "x://" * (BIG // 4), "ab://c@" * (BIG // 7), "Authorization: " + "a," * (BIG // 2),
    "Authorization: " + '"\\' * (BIG // 2), "a=" * (BIG // 2), ":" * BIG, "aB" * (BIG // 2) + "=x",
    '"token":"' * (BIG // 9), "a." * (BIG // 2) + "token", "bearer " * (BIG // 7), 'password="' + '\\"' * (BIG // 2),
    "token:" * (BIG // 6), "-u" * (BIG // 2), " -u" * (BIG // 3), "@:" * (BIG // 2), "a " * (BIG // 2),
    "\u0440" * BIG, "\u0301" * BIG, "\u200b" * BIG, "p " * (BIG // 2), ".-ua" * (BIG // 4),
)


class HookCase(support.ScratchCase):
    def hook(self, kind="command"):
        command = JEV_COMMAND if kind == "jev" else HOOK_COMMAND
        config = support.make_config(self.root, triage={"kind": kind, "command": command})
        answer = JEV_NOISE_ANSWER if kind == "jev" else NOISE_ANSWER
        runner = support.FakeRunner(lambda argv, input_bytes: support.ok(answer))
        return triage.Triage(config, runner), runner, config

    def outcome(self, title, content, kind="command"):
        """WITHHELD or TRIAGED for one message, checking the decision that goes with it."""
        hook, runner, config = self.hook(kind)
        message = memory.Message(id="m1", sender=support.PEER_ID, attested=False, title=title, content=content,
                                 priority=5, created_at="2026-12-21T00:00:00Z")
        decision = triage.decide(message, hook.classify(title, content), config)
        if runner.calls:
            self.assertEqual(decision, TRIAGED_DECISION)
            return TRIAGED
        self.assertEqual(decision, WITHHELD_DECISION)
        return WITHHELD

    def assert_withheld_everywhere(self, text):
        """Withheld as the content, as the title, and inside ordinary text, for both hook kinds."""
        for kind in ("command", "jev"):
            for title, content in (("status", text), (text, "body"), ("status", "note: " + text + " (rotated)")):
                with self.subTest(kind=kind, title=ascii(title)[:40], content=ascii(content)[:40]):
                    self.assertEqual(self.outcome(title, content, kind), WITHHELD)


class ProbeFormTest(HookCase):
    def test_table_shape(self):
        self.assertEqual(len(PROBE_FORMS), 36)
        self.assertEqual(sorted(name for name, _form, missed in PROBE_FORMS if missed), sorted(PROBE_MISSED))
        self.assertEqual(len(PROBE_MISSED), 16)

    def test_every_probe_form_is_withheld(self):
        for name, form, _missed in PROBE_FORMS:
            with self.subTest(name=name):
                self.assert_withheld_everywhere(form % V)

    def test_every_probe_form_is_withheld_with_a_short_value(self):
        for name, form, _missed in PROBE_FORMS:
            if name in RUN_ONLY_FORMS:
                continue
            for value in (SHORT, R3):
                with self.subTest(name=name, value=value):
                    self.assert_withheld_everywhere(form % value)


class RoundThreeFormTest(HookCase):
    def test_table_shape(self):
        self.assertEqual(len(ROUND_THREE_MISSES), 22)
        self.assertEqual(len(ROUND_THREE_FORMS), 60)
        self.assertEqual([name for name, _text, expected in ROUND_THREE_FORMS if expected == TRIAGED], ["bare-short"])

    def test_the_twenty_two_round_three_misses_are_withheld(self):
        for text in ROUND_THREE_MISSES:
            with self.subTest(text=ascii(text)):
                self.assert_withheld_everywhere(text)

    def test_every_round_three_form_has_its_written_outcome(self):
        for name, text, expected in ROUND_THREE_FORMS:
            with self.subTest(name=name):
                if expected == WITHHELD:
                    self.assert_withheld_everywhere(text)
                else:
                    self.assertEqual(self.outcome("status", text), expected)


class RoundOneFormTest(HookCase):
    def test_every_round_one_form_is_withheld(self):
        self.assertGreaterEqual(len(ROUND_ONE_FORMS), 55)
        for text in ROUND_ONE_FORMS:
            with self.subTest(text=text[:60]):
                self.assert_withheld_everywhere(text)

    def test_disguised_words_are_withheld(self):
        for text in DISGUISED_FORMS:
            with self.subTest(text=ascii(text)[:60]):
                self.assert_withheld_everywhere(text)


class OrdinaryMessageTest(HookCase):
    def test_ordinary_status_messages(self):
        for text, expected in ORDINARY:
            with self.subTest(text=text):
                self.assertEqual(self.outcome(text, "body"), expected)
                self.assertEqual(self.outcome("status", text), expected)

    def test_false_positive_rate_is_the_stated_one(self):
        self.assertEqual(len(ORDINARY), ORDINARY_COUNT)
        self.assertEqual(sum(1 for _text, expected in ORDINARY if expected == WITHHELD), ORDINARY_WITHHELD)

    def test_near_misses(self):
        for text, expected in NEAR_MISSES:
            with self.subTest(text=text):
                self.assertEqual(self.outcome("status", text), expected)

    def test_a_clean_message_is_triaged_with_the_whole_text(self):
        hook, runner, _config = self.hook()
        hook.classify("build green", "all checks ran")
        self.assertEqual(json.loads(runner.calls[0][1])["state"], "build green | all checks ran")


class WithheldIsNeverDroppedTest(HookCase):
    def test_withheld_message_is_delivered_even_when_the_hook_would_drop_it(self):
        self.assertEqual(self.outcome("status", "password=%s" % SHORT), WITHHELD)

    def test_jev_kind_writes_no_state_file_when_withheld(self):
        hook, runner, config = self.hook("jev")
        hook.classify("status", "password=%s" % SHORT)
        self.assertEqual(runner.calls, [])
        tmp_dir = Path(config.tmp_dir)
        self.assertEqual(sorted(tmp_dir.iterdir()) if tmp_dir.exists() else [], [])

    def test_bypass_still_wins(self):
        config = support.make_config(self.root, triage={"kind": "command", "command": HOOK_COMMAND},
                                     authority={"bypass_priority": 9})
        hook = triage.Triage(config, support.FakeRunner(lambda a, i: support.ok(NOISE_ANSWER)))
        message = memory.Message(id="m1", sender=support.PEER_ID, attested=False, title="status",
                                 content="password=%s" % SHORT, priority=9, created_at="2026-12-21T00:00:00Z")
        self.assertEqual(triage.decide(message, hook.classify(message.title, message.content), config),
                         ("deliver", "bypass"))


class WithheldDeliveredOnceTest(deliver_tests.DelivererCase):
    """End to end through the deliverer: a withheld message is sent exactly once and never reaches the hook."""

    def test_withheld_message_is_sent_once_and_never_triaged(self):
        d = self.make([support.row("w1", title="status", payload="pin: 4821")], answers={"status": ("noise", 0.99)})
        self.assertEqual(d.round(), 1)
        self.assertEqual(d.round(), 0)
        self.assertEqual(self.target.sent, ["[A2A] from peer-agent (claimed) p5 id w1: status | pin: 4821"])
        self.assertEqual([call for call in self.runner.calls if call[0] == HOOK_COMMAND], [])
        self.assertEqual(self.seen(), ["w1"])
        self.assertIn(" delivered id=w1 ", self.log_text())
        self.assertIn("reason=triage: withheld (suspicion)", self.log_text())
        self.assertNotIn("4821", self.log_text())
        self.assertEqual(self.log_text(deliver_tests.deliver.NOISE_LOG), "")

    def test_withheld_message_waits_for_an_idle_agent_then_is_sent_once(self):
        d = self.make([support.row("w1", title="status", payload="pin: 4821")], answers={"status": ("noise", 0.99)})
        self.target.idle = False
        self.assertEqual(d.round(), 0)
        self.assertEqual(self.target.sent, [])
        self.target.idle = True
        self.assertEqual(d.round(), 1)
        self.assertEqual(d.round(), 0)
        self.assertEqual(len(self.target.sent), 1)
        self.assertEqual([call for call in self.runner.calls if call[0] == HOOK_COMMAND], [])


class LinearTimeTest(HookCase):
    def test_pathological_inputs_finish_under_the_ceiling(self):
        hook, _runner, _config = self.hook()
        for text in PATHOLOGICAL:
            with self.subTest(head=ascii(text[:24])):
                self.assertGreaterEqual(len(text), BIG - 20)
                started = time.monotonic()
                hook.classify("status", text)
                hook.classify(text, "body")
                elapsed = time.monotonic() - started
                self.assertLess(elapsed, CEILING_SECS, "classify took %.2f s" % elapsed)


class HookFailureTest(HookCase):
    def test_a_failing_or_slow_hook_still_delivers(self):
        def timed_out(argv, input_bytes):
            raise proc.RunnerError("runner error: triage-hook timed out after 25 s")

        config = support.make_config(self.root, triage={"kind": "command", "command": HOOK_COMMAND})
        for handler in (timed_out, lambda a, i: support.failed(3)):
            with self.subTest(handler=handler):
                hook = triage.Triage(config, support.FakeRunner(handler))
                self.assertIsNone(hook.classify("build green", "all checks ran"))


if __name__ == "__main__":
    unittest.main()
