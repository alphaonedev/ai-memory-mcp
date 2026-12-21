"""Triage withholds on suspicion (#10784 class C): a body that may hold a credential never reaches a triage hook.

The rule is withhold, not mask: before any hook runs, the title and content are checked by a deliberately broad
detector (a credential word after case folding, look-alike folding and separator removal; a command-line credential
flag; armour; URL userinfo; a 20+ character run of base64, hex or URL-safe characters; any text that is not plain
decodable Unicode). A suspicious message is not triaged: it is delivered as an action, with the reason
"triage: withheld (suspicion)". It is never dropped, digested or logged as noise.

Every expected outcome below is written out by hand. "withheld" means the hook never ran and the message is
delivered; "triaged" means the hook ran. Over-withholding is accepted (the message is still delivered at once); a
miss is not. The hook in these tests always answers noise with full confidence, so a missed withhold would drop the
message into the noise log.
"""

import json
import time
import unittest
from pathlib import Path

from a2alib import memory, proc, triage

from tests import support

HOOK_COMMAND = ["triage-hook"]
JEV_COMMAND = ["jev-classify"]
NOISE_ANSWER = b'{"choice": "noise", "confidence": 0.99}'
JEV_NOISE_ANSWER = b'{"cls": {"choice": "noise", "probabilities": {"noise": 0.99}}}'
WITHHELD_DECISION = ("deliver", "triage: withheld (suspicion)")
TRIAGED_DECISION = ("noise", "noise p=0.99")
WITHHELD = "withheld"
TRIAGED = "triaged"
V = "Zq7Wv3Kp9Lm2Xr8Tn4Yb"  # the reviewer's probe value (20 characters)
S = "Zq8vR2xK7pL4w"  # the round-1 table value (13 characters: shorter than an encoded run)
SHORT = "hunter2x"  # a short value: only the structure around it can make it suspicious
CEILING_SECS = 2.0
BIG = 200_000

# The 36 forms of the round-2 probe, with the 20-character value. The 16 the round-2 masker missed are marked.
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
# The value alone is an encoded run; the forms below are withheld with the short value too, on their structure.
RUN_ONLY_FORMS = ("base64-innocuous",)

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

# Ordinary status messages, each with the outcome written out by hand. 13 of 40 are withheld: a false-positive
# rate of 32.5 percent on this corpus, accepted because a withheld message is still delivered at once.
ORDINARY = (
    ("build green on release branch", TRIAGED),
    ("PR 10796 ready for review", TRIAGED),
    ("tests passed: 412 of 412", WITHHELD),
    ("lane a2a-tools-10784 finished round 3", TRIAGED),
    ("merged into release/v1.0.0 at 1f189a3c", TRIAGED),
    ("head 6b239a11653f6c04ece55d3210aa36509f16cf34", WITHHELD),
    ("CI queued behind two runs", TRIAGED),
    ("disk at 61% on t9, pruning old targets", TRIAGED),
    ("review verdict LAND for PR 10790", TRIAGED),
    ("the doctor posture check is green", TRIAGED),
    ("waiting on the conductor", TRIAGED),
    ("rebased nothing; branch is fast-forward", TRIAGED),
    ("starting the delta review now", TRIAGED),
    ("blocked: need the design call", WITHHELD),
    ("checkpoint written to handoff file", TRIAGED),
    ("keyboard layout fixed in the docs", WITHHELD),
    ("author field shows the right name", WITHHELD),
    ("session ended cleanly", WITHHELD),
    ("update: 3 issues closed, 2 open", TRIAGED),
    ("memory store ok, recall ok", TRIAGED),
    ("fleet resource guard ran, all floors held", TRIAGED),
    ("see /home/user/project/tools/a2a for the files", WITHHELD),
    ("mail alice@example.com about it", TRIAGED),
    ("see https://example.com/pkg@v1.2", TRIAGED),
    ("at 12:30 the build ran", TRIAGED),
    ("the password policy changed today", WITHHELD),
    ("bearer abc", WITHHELD),
    ("rerun requested for the flaky job", TRIAGED),
    ("PG tier is up again", TRIAGED),
    ("coverage at 91.2 percent", TRIAGED),
    ("assigned to the hard coder lane", WITHHELD),
    ("no new findings in round two", TRIAGED),
    ("GA standard 3 still open", TRIAGED),
    ("codegraph index refreshed", TRIAGED),
    ("please look at the failing test", TRIAGED),
    ("status: ready, head: abc123", TRIAGED),
    ("mkdir -p done", WITHHELD),
    ("ratio 3:1 and a=b", TRIAGED),
    ("beginning the soak run", WITHHELD),
    ("max_tokens: 100", WITHHELD),
)
ORDINARY_WITHHELD = 13

# Near misses: names that hold a credential word but no credential. Withheld by design (the word is enough).
NEAR_MISSES = (
    ("token_count: 5", WITHHELD),
    ("max_tokens: 100", WITHHELD),
    ("tokenizer: bpe", WITHHELD),
    ("secretName: db-creds", WITHHELD),
    ("pwd: /home/user/project", WITHHELD),
    ("mail alice@example.com about it", TRIAGED),
    ("see https://example.com/pkg@v1.2", TRIAGED),
    ("the password policy changed today", WITHHELD),
    ("keyboard: us", WITHHELD),
    ("bearer abc", WITHHELD),
    ("at 12:30 the build ran", TRIAGED),
)

# 200K-character inputs shaped to make a scanner backtrack or rescan.
PATHOLOGICAL = (
    "a" * BIG, "password=" * (BIG // 9), "-----BEGIN " * (BIG // 11), "-----BEGIN PRIVATE KEY-----" + "-----END x" * (BIG // 10),
    "x://" * (BIG // 4), "ab://c@" * (BIG // 7), "Authorization: " + "a," * (BIG // 2),
    "Authorization: " + '"\\' * (BIG // 2), "a=" * (BIG // 2), ":" * BIG, "aB" * (BIG // 2) + "=x",
    '"token":"' * (BIG // 9), "a." * (BIG // 2) + "token", "bearer " * (BIG // 7), 'password="' + '\\"' * (BIG // 2),
    "token:" * (BIG // 6), "-u" * (BIG // 2), " -u" * (BIG // 3), "@:" * (BIG // 2), "a " * (BIG // 2),
    "\u0440" * BIG, "\u0301" * BIG, "\u200b" * BIG, "p " * (BIG // 2),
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
                with self.subTest(kind=kind, title=title[:40], content=content[:40]):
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
            with self.subTest(name=name):
                self.assert_withheld_everywhere(form % SHORT)

    def test_the_sixteen_missed_forms_are_withheld(self):
        forms = {name: form for name, form, _missed in PROBE_FORMS}
        for name in PROBE_MISSED:
            for value in (V, SHORT):
                with self.subTest(name=name, value=value):
                    self.assert_withheld_everywhere(forms[name] % value)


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

    def test_false_positive_rate_is_the_stated_one(self):
        self.assertEqual(len(ORDINARY), 40)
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
