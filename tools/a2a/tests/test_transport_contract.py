"""The Transport contract, run against every implementation with a fake backend.

Every transport: satisfies the Transport protocol, delivers exactly the sanitised one-line text, answers is_idle() with
a bool and capture() with a str, and on a backend failure raises TransportError with an exact message that never holds
the message text.
"""

import io
import json
import shlex
import unittest
import urllib.error

from a2alib import busy, config as cfgmod, transport

from tests import support

MESSAGE = "hello\nworld\x1b[31m red"
SANITISED = "hello world [31m red"


class Backend:
    """One transport plus its fake: what was delivered, and how to make the next send fail."""

    def __init__(self, case, kind):
        self.case, self.kind = case, kind
        root = support.scratch(case)
        self.pane = support.FakePane()
        self.stream = io.StringIO()
        self.requests = []
        self.status = 200
        if kind in ("tmux", "tmux-ssh"):
            config = support.make_config(root, **support.tmux_sections(kind))
        elif kind == "file":
            self.directory = root / "channel"
            config = support.make_config(root, transport={"kind": "file", "file_dir": str(self.directory),
                                                          "file_max_pending": 2})
        elif kind == "webhook":
            config = support.make_config(root, transport={"kind": "webhook", "webhook_url": support.WEBHOOK_URL})
        else:
            config = support.make_config(root, transport={"kind": kind})
        self.runner = support.FakeRunner(self.pane.handle)
        self.transport = transport.build_transport(config, runner=self.runner, environ={}, stream=self.stream,
                                                   opener=self.opener, sleep=lambda _s: None)

    def opener(self, request, timeout):
        self.requests.append((request, timeout))
        if self.status == "error":
            raise urllib.error.URLError("refused")
        return self.status

    def delivered(self):
        if self.kind in ("tmux", "tmux-ssh"):
            return list(self.pane.submitted)
        if self.kind == "file":
            names = sorted(p for p in self.directory.iterdir() if p.suffix == transport.FILE_SUFFIX)
            return [p.read_text(encoding="utf-8").rstrip("\n") for p in names]
        if self.kind == "webhook":
            return [json.loads(r.data.decode("utf-8"))["text"] for r, _t in self.requests]
        return self.stream.getvalue().splitlines()

    def break_backend(self):
        """Make the next send fail; the exact TransportError message it must raise."""
        if self.kind in ("tmux", "tmux-ssh"):
            self.pane.fail = 1
            return "%s load-buffer failed: exit 1" % self.kind
        if self.kind == "file":
            self.directory.parent.joinpath("blocker").write_text("x", encoding="utf-8")
            self.transport.directory = self.directory.parent / "blocker" / "sub"
            return "file send failed: NotADirectoryError"
        if self.kind == "webhook":
            self.status = 503
            return "webhook send failed: HTTP 503"
        self.stream.close()
        return "stdout send failed: ValueError"


class TransportContractTest(unittest.TestCase):
    def kinds(self):
        return cfgmod.TRANSPORT_KINDS

    def test_every_kind_is_covered(self):
        self.assertEqual(sorted(self.kinds()), ["file", "stdout", "tmux", "tmux-ssh", "webhook"])

    def test_protocol(self):
        for kind in self.kinds():
            with self.subTest(kind=kind):
                backend = Backend(self, kind)
                self.assertIsInstance(backend.transport, transport.Transport)
                self.assertEqual(backend.transport.kind, kind)

    def test_send_delivers_sanitised_text(self):
        for kind in self.kinds():
            with self.subTest(kind=kind):
                backend = Backend(self, kind)
                backend.transport.send(MESSAGE)
                self.assertEqual(backend.delivered(), [SANITISED])

    def test_is_idle_and_capture_types(self):
        for kind in self.kinds():
            with self.subTest(kind=kind):
                backend = Backend(self, kind)
                self.assertIs(backend.transport.is_idle(), True)
                self.assertIsInstance(backend.transport.capture(), str)

    def test_failure_is_exact_and_holds_no_text(self):
        for kind in self.kinds():
            with self.subTest(kind=kind):
                backend = Backend(self, kind)
                expected = backend.break_backend()
                with self.assertRaises(transport.TransportError) as caught:
                    backend.transport.send("SECRET-TEXT-" + MESSAGE)
                self.assertEqual(str(caught.exception), expected)
                self.assertNotIn("SECRET-TEXT", str(caught.exception))


class PaneTransportTest(unittest.TestCase):
    def test_busy_pane_is_not_idle(self):
        for kind in ("tmux", "tmux-ssh"):
            with self.subTest(kind=kind):
                backend = Backend(self, kind)
                backend.pane.busy = True
                self.assertIs(backend.transport.is_idle(), False)
                self.assertIs(backend.transport.state(), busy.PaneState.BUSY)

    def test_failed_capture_reads_empty(self):
        backend = Backend(self, "tmux")
        backend.pane.fail = 1
        self.assertIs(backend.transport.state(), busy.PaneState.EMPTY)
        self.assertIs(backend.transport.is_idle(), False)

    def test_local_argv_exact(self):
        backend = Backend(self, "tmux")
        backend.transport.send("hi")
        argvs = [call[0] for call in backend.runner.calls]
        self.assertEqual(argvs, [
            ["tmux", "load-buffer", "-b", transport.BUFFER_NAME, "-"],
            ["tmux", "paste-buffer", "-d", "-p", "-b", transport.BUFFER_NAME, "-t", support.TARGET],
            ["tmux", "send-keys", "-t", support.TARGET, transport.ENTER_KEY],
        ])
        self.assertEqual(backend.runner.calls[0][1], b"hi")

    def test_ssh_argv_exact(self):
        backend = Backend(self, "tmux-ssh")
        backend.transport.capture()
        argv = backend.runner.calls[0][0]
        self.assertEqual(argv[:3], ["ssh", "--", support.SSH_HOST])
        self.assertEqual(shlex.split(argv[3]), ["tmux", "capture-pane", "-p", "-J", "-t", support.TARGET, "-S",
                                                transport.CAPTURE_HISTORY_LINES])
        self.assertEqual(len(argv), 4)

    def test_file_channel_busy_at_max_pending(self):
        backend = Backend(self, "file")
        backend.transport.send("one")
        self.assertIs(backend.transport.is_idle(), True)
        backend.transport.send("two")
        self.assertIs(backend.transport.is_idle(), False)
        self.assertEqual(len(backend.transport.capture().splitlines()), 2)

    def test_webhook_unreachable(self):
        backend = Backend(self, "webhook")
        backend.status = "error"
        with self.assertRaises(transport.TransportError) as caught:
            backend.transport.send("x")
        self.assertEqual(str(caught.exception), "webhook send failed: URLError")

    def test_webhook_http_error(self):
        backend = Backend(self, "webhook")

        def opener(request, timeout):
            raise urllib.error.HTTPError(support.WEBHOOK_URL, 401, "no", {}, None)

        backend.transport.opener = opener
        with self.assertRaises(transport.TransportError) as caught:
            backend.transport.send("x")
        self.assertEqual(str(caught.exception), "webhook send failed: HTTP 401")

    def test_webhook_never_follows_redirects(self):
        handler = transport._NoRedirect()
        self.assertIsNone(handler.redirect_request(None, None, 302, "Found", {}, "https://elsewhere.invalid/"))


class BuildTransportErrorsTest(unittest.TestCase):
    def test_missing_fields(self):
        root = support.scratch(self)
        config = support.make_config(root)
        cases = {
            "tmux": "config error: transport.target is required for transport tmux",
            "tmux-ssh": "config error: transport.target is required for transport tmux-ssh",
            "file": "config error: transport.file_dir is required for transport file",
            "webhook": "config error: transport.webhook_url is required for transport webhook",
        }
        for kind, message in cases.items():
            with self.subTest(kind=kind):
                with self.assertRaises(cfgmod.ConfigError) as caught:
                    transport.build_transport(config, kind=kind, runner=support.FakeRunner(), environ={})
                self.assertEqual(str(caught.exception), message)

    def test_pane_needs_profile(self):
        root = support.scratch(self)
        config = support.make_config(root, transport={"kind": "tmux", "target": support.TARGET})
        with self.assertRaises(cfgmod.ConfigError) as caught:
            transport.build_transport(config, runner=support.FakeRunner(), environ={})
        self.assertEqual(str(caught.exception), "config error: profile.name is required for transport tmux")


if __name__ == "__main__":
    unittest.main()
