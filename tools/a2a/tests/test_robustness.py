"""Fail-closed edges: the runner reaps a whole process group, the webhook has a total deadline and no ambient proxy,
the deliver loop survives any round failure and stops at once on a signal, private directories are checked for owner
and mode, and text that is not valid UTF-8 is a TransportError. Every expected message is written out by hand."""

import errno
import http.server
import io
import os
import signal
import subprocess
import sys
import threading
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

import deliver
import send_file
import send_verified
from a2alib import config as cfgmod, proc, state, transport as tmod

from tests import support

PYTHON = sys.executable
GRANDCHILD_CODE = "import time; time.sleep(30)"
REAP_WAIT_SECS = 5.0
REAP_POLL_SECS = 0.05
SHORT_TIMEOUT = 1
LEFT_OPEN_TIMEOUT = 20
FAST_RETURN_CEILING_SECS = 8.0
PROC_ROOT = Path("/proc")
ZOMBIE_STATE = "Z"
WEBHOOK_TIMEOUT = 1
DRIP_STEPS = 24
DRIP_STEP_SECS = 0.25
DEADLINE_CEILING_SECS = 4.0
SERVE_TIMEOUT = 10
SIGNAL_CEILING_SECS = 5.0
START_WAIT_SECS = 20.0
LONG_POLL_SECS = 3600
NOT_UTF8 = "lone \ud800 surrogate"
NOT_UTF8_MESSAGE = "%s send failed: text is not valid UTF-8"
CONTROL_URLS = ("https://hooks.example.invalid/a\r\nX-Injected: 1", "https://hooks.example.invalid/a\tb",
                "https://hooks.example.invalid/a b", "https://hooks.example.invalid/a\x00",
                "https://hooks.example.invalid/a\u2028", "https://hooks.example.invalid/a\x7f",
                "https://hooks.example.invalid\n/a")
CONTROL_MESSAGE = "transport.webhook_url must not hold whitespace or control characters"
CLEAR_TOKEN_MESSAGE = ("transport.webhook_allow_http with a webhook token sends the token in clear text; set "
                       "transport.webhook_token_in_clear = true to accept that risk")
PLAIN_URL = "http://hooks.example.invalid/a2a"


def child(code):
    return [PYTHON, "-I", "-c", code]


def raised(fn, *args, **kwargs):
    """The exception `fn` raises, or None; lets a test fail by assertion rather than by error."""
    try:
        fn(*args, **kwargs)
    except Exception as exc:  # noqa: BLE001 - the test asserts on what was raised
        return exc
    return None


def alive(pid):
    """True while `pid` runs; a zombie (exited, not yet reaped) counts as gone."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        stat = (PROC_ROOT / str(pid) / "stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return PROC_ROOT.is_dir() is False
    return stat[stat.rfind(")") + 1:].split()[0] != ZOMBIE_STATE


def open_fds():
    return len(os.listdir(PROC_ROOT / "self" / "fd"))


class GroupKillTest(support.ScratchCase):
    """A child that starts a grandchild holding its stdout: the runner must kill both and keep no pipe open."""

    def spawn_argv(self, then):
        self.pid_file = self.root / "grandchild.pid"
        code = ("import subprocess, sys\n"
                "g = subprocess.Popen([sys.executable, '-I', '-c', %r])\n"
                "open(%r, 'w').write(str(g.pid))\n%s" % (GRANDCHILD_CODE, str(self.pid_file), then))
        return child(code)

    def grandchild(self):
        pid = int(self.pid_file.read_text(encoding="utf-8"))
        self.addCleanup(self.reap, pid)
        return pid

    def reap(self, pid):
        if alive(pid):
            os.kill(pid, signal.SIGKILL)

    def assert_gone(self, pid):
        deadline = time.monotonic() + REAP_WAIT_SECS
        while alive(pid) and time.monotonic() < deadline:
            time.sleep(REAP_POLL_SECS)
        self.assertFalse(alive(pid), "grandchild %d survived the runner" % pid)

    def test_grandchild_holding_output_after_exit_is_killed(self):
        run = proc.make_runner({"PATH": "/usr/bin:/bin"})
        started = time.monotonic()
        exc = raised(run, self.spawn_argv(""), timeout=LEFT_OPEN_TIMEOUT)
        elapsed = time.monotonic() - started
        pid = self.grandchild()
        self.assertIsInstance(exc, proc.RunnerError, repr(exc))
        self.assertEqual(str(exc), "runner error: %s left its output open after exit" % PYTHON)
        self.assertLess(elapsed, FAST_RETURN_CEILING_SECS)
        self.assert_gone(pid)

    def test_grandchild_is_killed_on_timeout(self):
        run = proc.make_runner({"PATH": "/usr/bin:/bin"})
        exc = raised(run, self.spawn_argv("import time; time.sleep(60)"), timeout=SHORT_TIMEOUT)
        pid = self.grandchild()
        self.assertIsInstance(exc, proc.RunnerError, repr(exc))
        self.assertEqual(str(exc), "runner error: %s timed out after %s s" % (PYTHON, SHORT_TIMEOUT))
        self.assert_gone(pid)

    @unittest.skipUnless((PROC_ROOT / "self" / "fd").is_dir(), "needs /proc/self/fd")
    def test_no_pipe_stays_open(self):
        run = proc.make_runner({"PATH": "/usr/bin:/bin"})
        run(child("pass"), timeout=SERVE_TIMEOUT)
        before = open_fds()
        raised(run, self.spawn_argv("import time; time.sleep(60)"), timeout=SHORT_TIMEOUT)
        self.grandchild()
        raised(run, child("import sys\nwhile True: sys.stdout.write('x' * 65536)"), timeout=SERVE_TIMEOUT)
        self.assertEqual(open_fds(), before)

    def test_argument_the_os_cannot_take_is_a_runner_error(self):
        run = proc.make_runner({"PATH": "/usr/bin:/bin"})
        exc = raised(run, child("pass") + [NOT_UTF8], timeout=SERVE_TIMEOUT)
        self.assertIsInstance(exc, proc.RunnerError, repr(exc))
        self.assertEqual(str(exc), "runner error: an argument cannot be encoded for the operating system")


class Server:
    """A loopback HTTP server in a thread, counting the requests each path gets."""

    def __init__(self, case, respond):
        self.hits = {}
        hits = self.hits

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                hits[self.path] = hits.get(self.path, 0) + 1
                respond(self)

            def log_message(self, *_args):
                pass

        self.httpd = http.server.ThreadingHTTPServer((support.LOOPBACK_HOST, 0), Handler)
        self.httpd.daemon_threads = True
        self.httpd.block_on_close = False
        thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        thread.start()
        case.addCleanup(thread.join, SERVE_TIMEOUT)
        case.addCleanup(self.httpd.server_close)
        case.addCleanup(self.httpd.shutdown)
        self.base = "http://%s:%d" % (support.LOOPBACK_HOST, self.httpd.server_address[1])

    def total(self):
        return sum(self.hits.values())


def answer(status, location=None):
    def respond(handler):
        handler.send_response(status)
        if location:
            handler.send_header("Location", location)
        handler.send_header("Content-Length", "0")
        handler.end_headers()
    return respond


def drip(handler):
    """A status line, then one header line every DRIP_STEP_SECS: no single read ever times out."""
    handler.wfile.write(b"HTTP/1.1 200 OK\r\n")
    for _ in range(DRIP_STEPS):
        time.sleep(DRIP_STEP_SECS)
        try:
            handler.wfile.write(b"X-Drip: 1\r\n")
        except OSError:
            return
    try:
        handler.wfile.write(b"Content-Length: 0\r\n\r\n")
    except OSError:
        return


class NoProxyEnv:
    """Environment proxies pointed at `proxy`, with no bypass list."""

    def __init__(self, case, proxy):
        patcher = mock.patch.dict(os.environ, {"http_proxy": proxy, "https_proxy": proxy, "HTTP_PROXY": proxy,
                                               "HTTPS_PROXY": proxy, "no_proxy": "", "NO_PROXY": ""})
        patcher.start()
        case.addCleanup(patcher.stop)


class WebhookEdgeTest(support.ScratchCase):
    def webhook(self, url, timeout=SERVE_TIMEOUT, **kwargs):
        return tmod.WebhookTransport(url=url, token=None, timeout=timeout, **kwargs)

    def test_total_deadline(self):
        server = Server(self, drip)
        started = time.monotonic()
        exc = raised(self.webhook(server.base + "/hook", timeout=WEBHOOK_TIMEOUT).send, "hello")
        elapsed = time.monotonic() - started
        self.assertIsInstance(exc, tmod.TransportError, repr(exc))
        self.assertEqual(str(exc), "webhook send failed: no answer within %s s" % WEBHOOK_TIMEOUT)
        self.assertLess(elapsed, DEADLINE_CEILING_SECS)

    def test_redirect_is_not_followed(self):
        server = Server(self, lambda h: answer(302, server.base + "/elsewhere")(h) if h.path == "/hook"
                        else answer(200)(h))
        exc = raised(self.webhook(server.base + "/hook").send, "hello")
        self.assertIsInstance(exc, tmod.TransportError, repr(exc))
        self.assertEqual(str(exc), "webhook send failed: HTTP 302")
        self.assertEqual(server.hits, {"/hook": 1})

    def test_server_error(self):
        server = Server(self, answer(500))
        exc = raised(self.webhook(server.base + "/hook").send, "hello")
        self.assertIsInstance(exc, tmod.TransportError, repr(exc))
        self.assertEqual(str(exc), "webhook send failed: HTTP 500")

    def test_error_response_is_closed(self):
        body = io.BytesIO(b"error page")

        def opener(request, _timeout):
            raise urllib.error.HTTPError(request.full_url, 500, "Server Error", {}, body)

        exc = raised(self.webhook(support.WEBHOOK_URL, opener=opener).send, "hello")
        self.assertIsInstance(exc, tmod.TransportError, repr(exc))
        self.assertEqual(str(exc), "webhook send failed: HTTP 500")
        self.assertTrue(body.closed, "the error response was left open")

    def test_environment_proxy_is_ignored(self):
        target = Server(self, answer(200))
        proxy = Server(self, answer(200))
        NoProxyEnv(self, proxy.base)
        exc = raised(self.webhook(target.base + "/hook").send, "hello")
        self.assertIsNone(exc)
        self.assertEqual((target.total(), proxy.total()), (1, 0))

    def test_configured_proxy_is_used(self):
        target = Server(self, answer(200))
        proxy = Server(self, answer(200))
        doc = support.document(self.root, transport={"kind": "webhook", "webhook_url": target.base + "/hook",
                                                     "webhook_allow_http": True, "webhook_proxy": proxy.base})
        try:
            config = cfgmod.load_config(support.write_config(self.root, doc))
        except cfgmod.ConfigError as exc:
            self.fail("a configured proxy is refused: %s" % exc)
        exc = raised(tmod.build_transport(config).send, "hello")
        self.assertIsNone(exc)
        self.assertEqual((target.total(), proxy.total()), (0, 1))


class WebhookConfigTest(support.ScratchCase):
    def load(self, **transport):
        return cfgmod.load_config(support.write_config(
            self.root, support.document(self.root, transport={"kind": "webhook", **transport})))

    def rejects(self, message, **transport):
        exc = raised(self.load, **transport)
        self.assertIsInstance(exc, cfgmod.ConfigError, repr(exc))
        self.assertEqual(str(exc), "config error: " + message)

    def test_control_characters_and_whitespace(self):
        for url in CONTROL_URLS:
            with self.subTest(url=url):
                self.rejects(CONTROL_MESSAGE, webhook_url=url)

    def test_credentials(self):
        for url in ("https://user:pw@hooks.example.invalid/x", "https://user@hooks.example.invalid/x",
                    "https://@hooks.example.invalid/x", "https://user%40x:pw@hooks.example.invalid/x"):
            with self.subTest(url=url):
                self.rejects("transport.webhook_url must not carry credentials; use transport.webhook_token_file "
                             "or transport.webhook_token_env", webhook_url=url)

    def test_plain_http_with_a_token_needs_the_second_option(self):
        token_file = self.root / "token"
        token_file.write_text("x", encoding="utf-8")
        self.rejects(CLEAR_TOKEN_MESSAGE, webhook_url=PLAIN_URL, webhook_allow_http=True,
                     webhook_token_env=support.SECRET_ENV)
        self.rejects(CLEAR_TOKEN_MESSAGE, webhook_url=PLAIN_URL, webhook_allow_http=True,
                     webhook_token_file=str(token_file))
        self.rejects("transport.webhook_token_in_clear must be true or false", webhook_url=PLAIN_URL,
                     webhook_allow_http=True, webhook_token_env=support.SECRET_ENV, webhook_token_in_clear="yes")
        for transport in ({"webhook_url": PLAIN_URL, "webhook_allow_http": True},
                          {"webhook_url": PLAIN_URL, "webhook_allow_http": True, "webhook_token_in_clear": True,
                           "webhook_token_env": support.SECRET_ENV}):
            with self.subTest(transport=transport):
                exc = raised(self.load, **transport)
                self.assertIsNone(exc)

    def test_proxy_is_checked_like_the_url(self):
        cases = (
            ("transport.webhook_proxy must use https or http", "socks5://proxy.example.invalid:1080"),
            ("transport.webhook_proxy has no host", "http:///x"),
            ("transport.webhook_proxy must not carry credentials", "http://u:p@proxy.example.invalid:3128"),
            ("transport.webhook_proxy must not hold whitespace or control characters",
             "http://proxy.example.invalid\r\n:3128"),
        )
        for message, proxy in cases:
            with self.subTest(proxy=proxy):
                self.rejects(message, webhook_url=support.WEBHOOK_URL, webhook_proxy=proxy)


class FlakyDeliverer:
    """Rounds that raise each error in turn; then the stop event is set."""

    def __init__(self, errors, stop):
        self.errors, self.stop = list(errors), stop
        self.timing = {"poll_sleep_secs": 0}
        self.logged = []
        self.rounds = 0

    def round(self):
        self.rounds += 1
        if not self.errors:
            self.stop.set()
            return 0
        raise self.errors.pop(0)

    def log(self, event, message=None, reason=""):
        self.logged.append((event, reason))


class DeliverLoopTest(support.ScratchCase):
    def test_round_failures_never_end_the_loop(self):
        serve = getattr(deliver, "serve", None)
        if serve is None:
            self.fail("deliver has no serve(deliverer, stop) loop")
        stop = threading.Event()
        flaky = FlakyDeliverer([OSError(errno.EIO, "Input/output error"), proc.RunnerError("runner error: x"),
                                tmod.TransportError("stdout send failed: OSError"),
                                state.StateError("state error: y")], stop)
        exc = raised(serve, flaky, stop)
        self.assertIsNone(exc)
        self.assertEqual(flaky.rounds, 5)
        self.assertEqual(flaky.logged, [("round-failed", "[Errno 5] Input/output error"),
                                        ("round-failed", "runner error: x"),
                                        ("round-failed", "stdout send failed: OSError"),
                                        ("round-failed", "state error: y")])


class DeliverSignalTest(support.ScratchCase):
    """deliver.py as a real process: it keeps running through failed rounds and stops at once on a signal."""

    def start(self):
        doc = support.document(self.root, memory={"bin": str(self.root / "no-such-memory-bin"),
                                                  "db": str(self.root / "a2a.db")},
                               timing={"poll_sleep_secs": LONG_POLL_SECS})
        config = support.write_config(self.root, doc)
        env = {"PATH": "/usr/bin:/bin", "TMPDIR": str(self.root)}
        child_proc = subprocess.Popen([PYTHON, "-I", str(support.TOOLS_DIR / "deliver.py"), "--config", str(config)],
                                      stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                      env=env)
        self.addCleanup(self.stop_child, child_proc)
        pid_file = self.root / "state" / "deliver.pid"
        log = self.root / "state" / deliver.DELIVER_LOG
        deadline = time.monotonic() + START_WAIT_SECS
        while time.monotonic() < deadline and child_proc.poll() is None:
            if pid_file.exists() and log.exists() and " round-failed " in log.read_text(encoding="utf-8"):
                break
            time.sleep(REAP_POLL_SECS)
        self.assertIsNone(child_proc.poll(), "deliver.py ended after a failed round: %r" % (
            child_proc.stderr.read().decode("utf-8", "replace") if child_proc.poll() is not None else ""))
        self.assertTrue(pid_file.exists(), "deliver.py wrote no pid file")
        return child_proc, pid_file, log

    def stop_child(self, child_proc):
        if child_proc.poll() is None:
            child_proc.kill()
        child_proc.wait()
        child_proc.stderr.close()

    def stops_on(self, signum):
        child_proc, pid_file, log = self.start()
        started = time.monotonic()
        child_proc.send_signal(signum)
        try:
            code = child_proc.wait(timeout=SIGNAL_CEILING_SECS)
        except subprocess.TimeoutExpired:
            self.fail("deliver.py did not stop within %s s of signal %d" % (SIGNAL_CEILING_SECS, signum))
        self.assertLess(time.monotonic() - started, SIGNAL_CEILING_SECS)
        self.assertEqual(code, 0)
        self.assertFalse(pid_file.exists(), "the pid file was left behind")
        lines = log.read_text(encoding="utf-8").splitlines()
        self.assertTrue(lines[-1].endswith(" stopped"), lines[-1])

    def test_sigterm(self):
        self.stops_on(signal.SIGTERM)

    def test_sigint(self):
        self.stops_on(signal.SIGINT)


class PrivateDirTest(support.ScratchCase):
    def test_wider_than_0700_is_refused(self):
        for mode in (0o755, 0o750, 0o701, 0o777):
            with self.subTest(mode=oct(mode)):
                path = self.root / ("wide-%o" % mode)
                path.mkdir()
                os.chmod(path, mode)
                exc = raised(state.private_dir, path)
                self.assertIsInstance(exc, state.StateError, repr(exc))
                self.assertEqual(str(exc), "state error: %s has mode %04o, wider than 0700" % (path, mode))

    def test_narrower_is_kept(self):
        for mode in (0o700, 0o500):
            with self.subTest(mode=oct(mode)):
                path = self.root / ("narrow-%o" % mode)
                path.mkdir()
                os.chmod(path, mode)
                self.addCleanup(os.chmod, path, 0o700)
                self.assertEqual(state.private_dir(path), path)

    def test_owned_by_someone_else_is_refused(self):
        path = self.root / "theirs"
        path.mkdir(mode=0o700)
        owner = path.stat().st_uid
        with mock.patch.object(os, "geteuid", return_value=owner + 1):
            exc = raised(state.private_dir, path)
        self.assertIsInstance(exc, state.StateError, repr(exc))
        self.assertEqual(str(exc), "state error: %s is owned by uid %d, not by this user (uid %d)"
                         % (path, owner, owner + 1))

    def test_file_channel_refuses_a_wide_directory(self):
        path = self.root / "channel"
        path.mkdir()
        os.chmod(path, 0o755)
        exc = raised(tmod.FileChannel(directory=path, max_pending=5).send, "hello")
        self.assertIsInstance(exc, tmod.TransportError, repr(exc))
        self.assertEqual(str(exc), "file send failed: state error: %s has mode 0755, wider than 0700" % path)
        self.assertEqual(list(path.iterdir()), [])


class NotUtf8Test(support.ScratchCase):
    def assert_refused(self, kind, send):
        exc = raised(send, NOT_UTF8)
        self.assertIsInstance(exc, tmod.TransportError, repr(exc))
        self.assertEqual(str(exc), NOT_UTF8_MESSAGE % kind)

    def test_tmux(self):
        for kind in ("tmux", "tmux-ssh"):
            with self.subTest(kind=kind):
                runner = support.FakeRunner()
                target = tmod.build_transport(support.make_config(self.root, **support.tmux_sections(kind)),
                                              runner=runner, sleep=lambda _s: None)
                self.assert_refused(kind, target.send)
                self.assert_refused(kind, target.paste)
                self.assertEqual(runner.calls, [])

    def test_file(self):
        directory = self.root / "channel"
        self.assert_refused("file", tmod.FileChannel(directory=directory, max_pending=5).send)
        self.assertEqual(list(directory.iterdir()) if directory.exists() else [], [])

    def test_stdout(self):
        stream = io.StringIO()
        self.assert_refused("stdout", tmod.StdoutTransport(stream=stream).send)
        self.assertEqual(stream.getvalue(), "")

    def test_webhook(self):
        calls = []
        target = tmod.WebhookTransport(url=support.WEBHOOK_URL, token=None, timeout=SERVE_TIMEOUT,
                                       opener=lambda request, timeout: calls.append(request) or 200)
        self.assert_refused("webhook", target.send)
        self.assertEqual(calls, [])

    def test_send_verified_exit_code(self):
        config = support.write_config(self.root, support.document(self.root))
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdout", out):
            code = send_verified.main(["--config", str(config), "--text", NOT_UTF8], stderr=err)
        self.assertEqual((code, out.getvalue(), err.getvalue()),
                         (send_verified.NO_PANE, "", "error: " + NOT_UTF8_MESSAGE % "stdout" + "\n"))

    def test_send_file_exit_code(self):
        path = self.root / "note.txt"
        path.write_text("hello", encoding="utf-8")
        doc = support.document(self.root, memory={"bin": str(self.root / "no-such-memory-bin"),
                                                  "db": str(self.root / "a2a.db")})
        config = support.write_config(self.root, doc)
        out, err = io.StringIO(), io.StringIO()
        try:
            code = send_file.main(["--config", str(config), "--to", support.PEER_ID, "--title", NOT_UTF8,
                                   "--file", str(path)], stdout=out, stderr=err)
        except Exception as exc:  # noqa: BLE001 - an escaped exception is the defect under test
            code = exc
        self.assertEqual((code, out.getvalue(), err.getvalue()),
                         (1, "", "error: notify failed: runner error: an argument cannot be encoded for the "
                                 "operating system\n"))


if __name__ == "__main__":
    unittest.main()
