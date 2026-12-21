"""A secret is only named by the variable or file that holds it: it never reaches a repr, an exception, an argv, a log
or stderr."""

import io
import urllib.error

import restart
from a2alib import config as cfgmod, transport as tmod, triage

from tests import support

SECRET = support.SECRET_VALUE
TOKEN_FILE_KEY = "transport.webhook_token_file"
TOKEN_ENV_KEY = "transport.webhook_token_env"


def webhook_section(**extra):
    section = {"kind": "webhook", "webhook_url": support.WEBHOOK_URL}
    section.update(extra)
    return section


def assert_no_chained_cause(case, exc):
    """A traceback of `exc` shows no earlier exception (whose text could hold the secret)."""
    case.assertIsNone(exc.__cause__)
    case.assertTrue(exc.__context__ is None or exc.__suppress_context__)


class Opener:
    """Records requests; answers with `answer` (an int status or an exception to raise)."""

    def __init__(self, answer=200):
        self.answer, self.requests = answer, []

    def __call__(self, request, timeout):
        self.requests.append(request)
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer


class ReadSecretTest(support.ScratchCase):
    def test_file_value_is_stripped(self):
        path = self.root / "token"
        path.write_text(SECRET + "\n", encoding="utf-8")
        self.assertEqual(cfgmod.read_secret(TOKEN_FILE_KEY, path, TOKEN_ENV_KEY, None, {}), SECRET)

    def test_env_value(self):
        self.assertEqual(cfgmod.read_secret(TOKEN_FILE_KEY, None, TOKEN_ENV_KEY, support.SECRET_ENV,
                                            {support.SECRET_ENV: SECRET}), SECRET)

    def test_neither_named(self):
        self.assertIsNone(cfgmod.read_secret(TOKEN_FILE_KEY, None, TOKEN_ENV_KEY, None, {}))

    def test_error_messages_name_the_key_never_the_value(self):
        big = self.root / "big"
        big.write_bytes(SECRET.encode() * (cfgmod.MAX_SECRET_BYTES // len(SECRET) + 2))
        latin = self.root / "latin"
        latin.write_bytes(SECRET.encode() + b"\xff")
        empty = self.root / "empty"
        empty.write_bytes(b"  \n")
        cases = (
            (self.root / "missing", None, "config error: cannot read the secret file named by %s" % TOKEN_FILE_KEY),
            (big, None, "config error: the secret file named by %s is too large" % TOKEN_FILE_KEY),
            (latin, None, "config error: the secret file named by %s is not UTF-8" % TOKEN_FILE_KEY),
            (empty, None, "config error: the secret file named by %s is empty" % TOKEN_FILE_KEY),
            (None, support.SECRET_ENV, "config error: the environment variable named by %s is not set" % TOKEN_ENV_KEY),
        )
        for path, name, expected in cases:
            with self.subTest(expected=expected):
                with self.assertRaises(cfgmod.ConfigError) as caught:
                    cfgmod.read_secret(TOKEN_FILE_KEY, path, TOKEN_ENV_KEY, name, {support.SECRET_ENV: " "})
                self.assertEqual(str(caught.exception), expected)
                assert_no_chained_cause(self, caught.exception)


class WebhookSecretTest(support.ScratchCase):
    def build(self, answer=200):
        config = support.make_config(self.root, transport=webhook_section(webhook_token_env=support.SECRET_ENV))
        opener = Opener(answer)
        target = tmod.build_transport(config, environ={support.SECRET_ENV: SECRET}, opener=opener,
                                      runner=support.FakeRunner())
        return config, target, opener

    def test_token_goes_in_the_header_only(self):
        config, target, opener = self.build()
        target.send("hello")
        (request,) = opener.requests
        self.assertEqual(request.get_header("Authorization"), tmod.BEARER + SECRET)
        self.assertNotIn(SECRET, request.full_url)
        self.assertNotIn(SECRET.encode(), request.data)
        self.assertNotIn(SECRET, repr(target))
        self.assertNotIn(SECRET, repr(config))
        self.assertEqual(repr(target), "WebhookTransport(url=<config>, token=<set>)")

    def test_failures_never_carry_the_token(self):
        answers = (
            (urllib.error.HTTPError(support.WEBHOOK_URL, 401, SECRET, {}, None), "webhook send failed: HTTP 401"),
            (OSError(SECRET), "webhook send failed: OSError"),
            (ValueError(SECRET), "webhook send failed: ValueError"),
            (500, "webhook send failed: HTTP 500"),
        )
        for answer, expected in answers:
            with self.subTest(expected=expected):
                _config, target, _opener = self.build(answer)
                with self.assertRaises(tmod.TransportError) as caught:
                    target.send("hello")
                self.assertEqual(str(caught.exception), expected)
                assert_no_chained_cause(self, caught.exception)

    def test_credentials_in_the_url_are_refused_without_echo(self):
        url = "https://user:%s@hooks.example.invalid/a2a" % SECRET
        with self.assertRaises(cfgmod.ConfigError) as caught:
            support.make_config(self.root, transport=webhook_section(webhook_url=url))
        self.assertEqual(str(caught.exception), "config error: transport.webhook_url must not carry credentials; "
                                                "use transport.webhook_token_file or transport.webhook_token_env")

    def test_token_shapes_are_withheld_from_triage(self):
        for raw in ("token=%s" % SECRET, "Authorization: Bearer %s" % SECRET,
                    "https://user:%s@host/x" % SECRET, "password: %s" % SECRET):
            with self.subTest(raw=raw):
                self.assertTrue(triage.suspicious("title", raw))


class Popen:
    """Records one Popen call."""

    pid = 4242

    def __init__(self):
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        return self


class RestartSecretTest(support.ScratchCase):
    def test_token_travels_in_the_environment_never_argv(self):
        config = support.make_config(self.root, transport=webhook_section(webhook_token_env=support.SECRET_ENV))
        popen = Popen()
        pid = restart.start(config, {"PATH": "/usr/bin", support.SECRET_ENV: SECRET, "OTHER_SECRET": "x"}, popen)
        self.assertEqual(pid, Popen.pid)
        ((argv, kwargs),) = popen.calls
        self.assertFalse(any(SECRET in arg for arg in argv))
        self.assertEqual(kwargs["env"][support.SECRET_ENV], SECRET)
        self.assertNotIn("OTHER_SECRET", kwargs["env"])
        self.assertNotIn("shell", kwargs)

    def test_help_names_the_variable_key_not_a_value(self):
        out = io.StringIO()
        with self.assertRaises(SystemExit):
            restart.build_parser().print_help(out)
            raise SystemExit(0)
        self.assertIn(TOKEN_ENV_KEY, out.getvalue())
        self.assertNotIn(SECRET, out.getvalue())
