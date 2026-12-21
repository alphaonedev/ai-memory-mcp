"""Credential redaction (#10784 class C): structural, on a normalised, case-insensitive key name, in linear time.

Every expected output below is written out by hand. A key is sensitive when one of its words (split on `_`, `-`,
`.` and camelCase, case-folded) names a credential, when two adjacent words do (api key, access key, private key,
secret key, session id), or when the whole key run together ends in one (dbpassword). Values are redacted whole:
quoted (with escapes; an unterminated quote runs to the end of the text), unquoted (to a delimiter), an HTTP
Authorization value of any scheme, URL userinfo, and PEM blocks (to END, or to the end of the text).
"""

import time
import unittest

from a2alib import text as textmod

S = "Zq8vR2xK7pL4w"
R = textmod.REDACTED
PEM_BODY = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ" + S
SCRUB_CEILING_SECS = 2.0
LONG = 200000
LONG_FLOOR = 100000

POSITIVE = (
    ("access_token=%s" % S, "access_token=%s" % R),
    ("client_secret=%s" % S, "client_secret=%s" % R),
    ("DB_PASSWORD=%s" % S, "DB_PASSWORD=%s" % R),
    ("AWS_SECRET_ACCESS_KEY=%s" % S, "AWS_SECRET_ACCESS_KEY=%s" % R),
    ("aws_secret_access_key = %s" % S, "aws_secret_access_key = %s" % R),
    ('{"token": "%s"}' % S, '{"token": "%s"}' % R),
    ('{"password":"%s"}' % S, '{"password":"%s"}' % R),
    ('"refresh_token": "%s"' % S, '"refresh_token": "%s"' % R),
    ("Authorization: Basic %s" % S, "Authorization: %s" % R),
    ("password: '%s'" % S, "password: '%s'" % R),
    ("-----BEGIN OPENSSH PRIVATE KEY-----\n%s\n-----END OPENSSH PRIVATE KEY-----" % PEM_BODY, R),
    ("Authorization: Bearer %s" % S, "Authorization: %s" % R),
    ('authorization: Digest username="u", response="%s"' % S, "authorization: %s" % R),
    ("Proxy-Authorization: Negotiate %s" % S, "Proxy-Authorization: %s" % R),
    ("X-Api-Key: %s" % S, "X-Api-Key: %s" % R),
    ("apiKey=%s" % S, "apiKey=%s" % R),
    ("x-auth-token: %s" % S, "x-auth-token: %s" % R),
    ("xAuthToken=%s" % S, "xAuthToken=%s" % R),
    ("PASSWORD=%s" % S, "PASSWORD=%s" % R),
    ("passwd=%s" % S, "passwd=%s" % R),
    ("pwd=%s" % S, "pwd=%s" % R),
    ("passphrase: %s" % S, "passphrase: %s" % R),
    ("GITHUB_TOKEN=%s" % S, "GITHUB_TOKEN=%s" % R),
    ("private_key: %s" % S, "private_key: %s" % R),
    ("client.secret=%s" % S, "client.secret=%s" % R),
    ("session_token=%s" % S, "session_token=%s" % R),
    ("id_token=%s" % S, "id_token=%s" % R),
    ("secret_key=%s" % S, "secret_key=%s" % R),
    ('db-password = "%s"' % S, 'db-password = "%s"' % R),
    ("'api_key': '%s'" % S, "'api_key': '%s'" % R),
    ("https://user:%s@host.example/x" % S, "https://%s@host.example/x" % R),
    ("postgres://admin:%s@db.example:5432/app" % S, "postgres://%s@db.example:5432/app" % R),
    ("https://u:%s@x@host.example/" % S, "https://%s@host.example/" % R),
    ("use Bearer %s here" % S, "use bearer %s here" % R),
    ('curl -H "Authorization: Bearer %s"' % S, 'curl -H "Authorization: %s"' % R),
    ("token=%s&user=bob" % S, "token=%s&user=bob" % R),
    ("password=%s;user=bob" % S, "password=%s;user=bob" % R),
    ('{"secret": "a\\"%s"}' % S, '{"secret": "%s"}' % R),
    ('password: "%s and more' % S, 'password: "%s' % R),
    ("-----BEGIN RSA PRIVATE KEY----- %s" % S, R),
    ("before -----BEGIN PRIVATE KEY----- %s -----END PRIVATE KEY----- after" % S, "before %s after" % R),
    ("key sk-%s0123456789 end" % S, "key %s end" % R),
    ("ghp_%s0123456789abcdef" % S, R),
    ("id AKIA%s" % "ABCDEFGHIJKLMNOP", "id %s" % R),
    ("cookie: session=%s" % S, "cookie: %s" % R),
    ("Set-Cookie: sid=%s" % S, "Set-Cookie: %s" % R),
    ("x=password=%s" % S, "x=password=%s" % R),
    ("export DB_PASSWORD=%s" % S, "export DB_PASSWORD=%s" % R),
    ("password : %s" % S, "password : %s" % R),
    ("password:      %s" % S, "password:      %s" % R),
    ('token: "%s"' % S, 'token: "%s"' % R),
    ("password=%s" % (S * 80), "password=%s" % R),
    ("dbpassword=%s" % S, "dbpassword=%s" % R),
    ("clientSecret: %s" % S, "clientSecret: %s" % R),
    ("Authorization: Bearer %s then token=%s" % (S, S), "Authorization: %s then token=%s" % (R, R)),
    ("(password=%s)" % S, "(password=%s)" % R),
    ("token_value=%s" % S, "token_value=%s" % R),
    ("session_id=%s" % S, "session_id=%s" % R),
    ("SESSION-ID: %s" % S, "SESSION-ID: %s" % R),
    ("private_key_pem: %s" % S, "private_key_pem: %s" % R),
    ("{'Authorization': 'Bearer %s'}" % S, "{'Authorization': '%s'}" % R),
)

NEGATIVE = (
    "max_tokens: 500",
    "the token budget is low",
    "password reset done",
    "author: alice",
    "authority: high",
    "keyboard: us",
    "secretary: bob",
    "tokenizer=bpe",
    "passport: none",
    "Note: see https://host.example/path",
    "email me at bob@host.example",
    "ratio 3:1 and a=b",
    "BEGIN of the -----",
    "bearer of bad news",
    "monkey=banana",
    "key: value",
    "status: ready, head: abc123",
)

ADVERSARIAL = (
    ("repeated keys", "password=" * (LONG // 9)),
    ("unterminated quote", '"token": "' + "a" * LONG),
    ("repeated BEGIN", "-----BEGIN " * (LONG // 11)),
    ("BEGIN without END", "-----BEGIN PRIVATE KEY-----" + "a" * LONG),
    ("one long word", "a" * LONG),
    ("long keys with no separator", ("b" * 70 + " ") * (LONG // 71)),
    ("spaces before a separator", "password" + " " * LONG + "=" + S),
    ("scheme without userinfo", "https://" + "u" * LONG),
    ("repeated schemes", "x://" * (LONG // 4)),
    ("authorization continuation", "Authorization: Basic " + "a, " * (LONG // 3)),
    ("repeated bearer", "bearer " * (LONG // 7)),
    ("repeated pairs", "ab=" * (LONG // 3)),
    ("equals run", "=" * LONG),
    ("colon run", ":" * LONG),
    ("double quote run", '"' * LONG),
    ("single quote run", "'" * LONG),
    ("camel run", "aA" * (LONG // 2)),
    ("escapes", '"secret": "' + "\\" * LONG),
    ("at signs", "https://" + "@" * LONG),
)


class RedactionTest(unittest.TestCase):
    def test_table_has_at_least_forty_forms(self):
        self.assertGreaterEqual(len(POSITIVE), 40)

    def test_positive_forms_are_redacted_exactly(self):
        for raw, expected in POSITIVE:
            with self.subTest(raw=raw[:60]):
                self.assertEqual(textmod.scrub(raw), expected)

    def test_positive_forms_leave_no_secret_after_one_line(self):
        for raw, _expected in POSITIVE:
            with self.subTest(raw=raw[:60]):
                self.assertNotIn(S, textmod.scrub(textmod.one_line(raw)))

    def test_prose_is_unchanged(self):
        for raw in NEGATIVE:
            with self.subTest(raw=raw):
                self.assertEqual(textmod.scrub(raw), raw)

    def test_adversarial_inputs_are_linear(self):
        for name, raw in ADVERSARIAL:
            with self.subTest(case=name):
                self.assertGreaterEqual(len(raw), LONG_FLOOR)
                start = time.perf_counter()
                out = textmod.scrub(raw)
                elapsed = time.perf_counter() - start
                self.assertLess(elapsed, SCRUB_CEILING_SECS, "%s took %.2fs" % (name, elapsed))
                self.assertNotIn(S, out)


if __name__ == "__main__":
    unittest.main()
