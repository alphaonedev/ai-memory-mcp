"""Delivery transports behind one protocol: send(text), is_idle(), capture().

Implementations: tmux on this host, tmux on a peer over ssh, a file channel, stdout and a webhook. Message text never
reaches a command line: tmux gets it on stdin (load-buffer), ssh carries it on stdin too and its remote command is
built only from config values, each quoted. Text is sanitised (no newline, ESC or other control character) first, and
text that cannot be encoded as UTF-8 (a lone surrogate) is refused before any step runs: TransportError
"<kind> send failed: text is not valid UTF-8", which the programs report with exit 1.

The webhook has one total deadline (`timeout` seconds for the whole request, not per read): when it passes, the
connection is shut down and the send fails "webhook send failed: no answer within <timeout> s". Environment proxy
variables are never read; a proxy is used only when transport.webhook_proxy names one. Redirects are not followed and
an error response is closed. The shutdown cannot interrupt a connect still in progress (the socket does not exist yet
to the shut-down call): that request thread runs on until the socket timeout, and a request it then completes can
reach the server after the send was reported failed. The deliverer retries a failed send, so webhook delivery is
at-least-once: a slow endpoint may receive the same notice twice, never zero times.
"""

import http.client
import itertools
import json
import os
import shlex
import socket
import sys
import threading
import time
import typing
import urllib.error
import urllib.request
from pathlib import Path

from . import busy, config as cfgmod, proc, state, text as textmod

BUFFER_NAME = "a2a-deliver"
CAPTURE_HISTORY_LINES = "-200"
ENTER_KEY = "Enter"
FILE_SUFFIX = ".msg"
JSON_TYPE = "application/json"
BEARER = "Bearer "
ABORT_JOIN_SECS = 1.0
_SEQ = itertools.count()


class TransportError(Exception):
    """A delivery failed; the message names the transport and the step, never the text or a secret."""


def encoded(kind, text):
    """The sanitised text as UTF-8 bytes; text that cannot be encoded is a TransportError before anything is sent."""
    clean = textmod.sanitize(text)
    try:
        return clean.encode("utf-8")
    except UnicodeEncodeError:
        raise TransportError("%s send failed: text is not valid UTF-8" % kind) from None


@typing.runtime_checkable
class Transport(typing.Protocol):
    """What every delivery target offers."""

    kind: str

    def send(self, text: str) -> None: ...

    def is_idle(self) -> bool: ...

    def capture(self) -> str: ...


class _TmuxBase:
    """Shared tmux logic; subclasses say how one tmux argv is run (here, or on a peer)."""

    kind = ""

    def __init__(self, *, tmux_bin, target, profile, timing, runner, sleep=time.sleep):
        self.tmux_bin, self.target, self.profile = tmux_bin, target, profile
        self.timing, self.runner, self.sleep = timing, runner, sleep
        self.capture_error = None  # the error of the last failed capture, None after a capture that worked

    def _tmux(self, step, args, input_bytes=None):
        raise NotImplementedError

    def capture(self):
        result = self._tmux("capture", ["capture-pane", "-p", "-J", "-t", self.target, "-S", CAPTURE_HISTORY_LINES])
        return result.stdout.decode("utf-8", "replace")

    def state(self):
        """The pane state through the profile; a failed capture reads EMPTY."""
        try:
            captured = self.capture()
        except TransportError as exc:
            self.capture_error = str(exc)
            return busy.PaneState.EMPTY
        self.capture_error = None
        return busy.classify_pane(captured, self.profile, self.timing["capture_limit_chars"])

    def is_idle(self):
        return self.state() is busy.PaneState.IDLE

    def paste(self, text):
        """Put the sanitised text in the composer without submitting it."""
        self._tmux("load-buffer", ["load-buffer", "-b", BUFFER_NAME, "-"], encoded(self.kind, text))
        self._tmux("paste-buffer", ["paste-buffer", "-d", "-p", "-b", BUFFER_NAME, "-t", self.target])

    def press_enter(self):
        self._tmux("send-keys", ["send-keys", "-t", self.target, ENTER_KEY])

    def send(self, text):
        self.paste(text)
        self.sleep(self.timing["settle_secs"])
        self.press_enter()


class TmuxLocal(_TmuxBase):
    """A tmux pane on this host."""

    kind = "tmux"

    def _tmux(self, step, args, input_bytes=None):
        return _checked(self.runner, self.kind, step, [self.tmux_bin, *args], input_bytes,
                        self.timing["command_timeout_secs"])


class TmuxSsh(_TmuxBase):
    """A tmux pane on a peer, through ssh. The remote command holds only quoted config values."""

    kind = "tmux-ssh"

    def __init__(self, *, ssh_bin, ssh_host, ssh_options, **kwargs):
        super().__init__(**kwargs)
        self.ssh_bin, self.ssh_host, self.ssh_options = ssh_bin, ssh_host, tuple(ssh_options)

    def ssh_argv(self, tmux_args):
        """The local argv: ssh, its options, '--', the host, and one quoted remote command string."""
        remote = shlex.join([self.tmux_bin, *tmux_args])
        return [self.ssh_bin, *self.ssh_options, "--", self.ssh_host, remote]

    def _tmux(self, step, args, input_bytes=None):
        return _checked(self.runner, self.kind, step, self.ssh_argv(args), input_bytes,
                        self.timing["command_timeout_secs"])


def _checked(runner, kind, step, argv, input_bytes, timeout):
    try:
        result = runner(argv, input_bytes=input_bytes, timeout=timeout)
    except proc.RunnerError as exc:
        raise TransportError("%s %s failed: %s" % (kind, step, exc)) from None
    if result.returncode != 0:
        raise TransportError("%s %s failed: exit %d" % (kind, step, result.returncode))
    return result


class FileChannel:
    """One file per message in a private directory; reads busy once `max_pending` files wait unread."""

    kind = "file"

    def __init__(self, *, directory, max_pending):
        self.directory, self.max_pending = Path(directory), max_pending

    def pending(self):
        try:
            return sorted(p.name for p in self.directory.iterdir() if p.suffix == FILE_SUFFIX)
        except FileNotFoundError:
            return []

    def send(self, text):
        data = encoded(self.kind, text) + b"\n"
        name = "%020d-%d-%d%s" % (time.time_ns(), os.getpid(), next(_SEQ), FILE_SUFFIX)
        try:
            state.write_private(self.directory / name, data)
        except state.StateError as exc:
            raise TransportError("file send failed: %s" % exc) from None
        except OSError as exc:
            raise TransportError("file send failed: %s" % type(exc).__name__) from None

    def is_idle(self):
        return len(self.pending()) < self.max_pending

    def capture(self):
        return "\n".join(self.pending())


class StdoutTransport:
    """One line per message on a stream (stdout by default): for pipes, supervisors and tests."""

    kind = "stdout"

    def __init__(self, *, stream):
        self.stream = stream

    def send(self, text):
        line = encoded(self.kind, text).decode("utf-8") + "\n"
        try:
            self.stream.write(line)
            self.stream.flush()
        except (OSError, ValueError) as exc:
            raise TransportError("stdout send failed: %s" % type(exc).__name__) from None

    def is_idle(self):
        return True

    def capture(self):
        return ""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: it would carry the Authorization header to a host the config did not name."""

    def redirect_request(self, *args, **kwargs):
        return None


class _Connections:
    """The connections one webhook request opens, so the deadline can shut them down from another thread."""

    def __init__(self):
        self.lock = threading.Lock()
        self.open = []
        self.aborted = False

    def factory(self, cls):
        def make(*args, **kwargs):
            with self.lock:
                if self.aborted:
                    raise TimeoutError("the webhook deadline passed")
                conn = cls(*args, **kwargs)
                self.open.append(conn)
            return conn
        return make

    def abort(self):
        """Shut every connection down; a read blocked on one returns at once.

        A connection still connecting has no socket yet and is only closed: its connect runs on to the socket
        timeout, and the request may still complete after the caller reported failure (at-least-once)."""
        with self.lock:
            self.aborted = True
            conns = list(self.open)
        for conn in conns:
            sock = conn.sock
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            conn.close()


class _TrackedHTTP(urllib.request.HTTPHandler):
    def __init__(self, connections):
        super().__init__()
        self.connections = connections

    def http_open(self, req):
        return self.do_open(self.connections.factory(http.client.HTTPConnection), req)


class _TrackedHTTPS(urllib.request.HTTPSHandler):
    def __init__(self, connections):
        super().__init__()
        self.connections = connections

    def https_open(self, req):
        return self.do_open(self.connections.factory(http.client.HTTPSConnection), req, context=self._context)


def make_opener(proxy=None):
    """An opener `(request, timeout) -> status` that POSTs within one total deadline, never follows a redirect and
    uses only the proxy given here (environment proxy variables are never read)."""
    proxies = {} if proxy is None else {"http": proxy, "https": proxy}

    def opener(request, timeout):
        connections = _Connections()
        built = urllib.request.build_opener(urllib.request.ProxyHandler(proxies), _NoRedirect,
                                            _TrackedHTTP(connections), _TrackedHTTPS(connections))
        outcome = {}

        def run():
            try:
                with built.open(request, timeout=timeout) as response:
                    outcome["status"] = response.status
            except BaseException as exc:  # noqa: BLE001 - handed to the calling thread, which re-raises it
                outcome["error"] = exc

        worker = threading.Thread(target=run, name="a2a-webhook", daemon=True)
        worker.start()
        worker.join(timeout)
        if worker.is_alive():
            connections.abort()
            worker.join(ABORT_JOIN_SECS)
            error = outcome.get("error")
            if isinstance(error, urllib.error.HTTPError):
                error.close()
            raise TransportError("webhook send failed: no answer within %s s" % timeout)
        if "error" in outcome:
            raise outcome["error"]
        return outcome["status"]

    return opener


default_opener = make_opener()


class WebhookTransport:
    """POST {"text": ...} to the configured URL. The URL comes from config only, the token from a file or variable."""

    kind = "webhook"

    def __init__(self, *, url, token, timeout, opener=default_opener):
        self._url, self._token, self.timeout, self.opener = url, token, timeout, opener

    def __repr__(self):
        return "WebhookTransport(url=<config>, token=%s)" % ("<set>" if self._token else "<unset>")

    def send(self, text):
        clean = encoded(self.kind, text).decode("utf-8")
        body = json.dumps({"text": clean}).encode("utf-8")
        headers = {"Content-Type": JSON_TYPE}
        if self._token:
            headers["Authorization"] = BEARER + self._token
        request = urllib.request.Request(self._url, data=body, headers=headers, method="POST")
        try:
            status = self.opener(request, self.timeout)
        except urllib.error.HTTPError as exc:
            code = exc.code
            try:
                exc.close()
            except OSError:
                pass
            raise TransportError("webhook send failed: HTTP %d" % code) from None
        except (OSError, ValueError) as exc:
            raise TransportError("webhook send failed: %s" % type(exc).__name__) from None
        if not isinstance(status, int) or not 200 <= status < 300:
            raise TransportError("webhook send failed: HTTP %s" % status)

    def is_idle(self):
        return True

    def capture(self):
        return ""


def build_transport(config, *, kind=None, runner=None, environ=None, stream=None, opener=None, sleep=time.sleep):
    """The transport the config names (or `kind`, still configured from the same [transport] table)."""
    environ = os.environ if environ is None else environ
    tc = config.transport
    kind = kind or tc.kind
    if runner is None:
        runner = proc.make_runner(cfgmod.child_env(config, environ))
    if kind in ("tmux", "tmux-ssh"):
        if tc.target is None:
            raise cfgmod.ConfigError("config error: transport.target is required for transport %s" % kind)
        if config.profile is None:
            raise cfgmod.ConfigError("config error: profile.name is required for transport %s" % kind)
        common = dict(tmux_bin=tc.tmux_bin, target=tc.target, profile=config.profile, timing=config.timing,
                      runner=runner, sleep=sleep)
        if kind == "tmux":
            return TmuxLocal(**common)
        if tc.ssh_host is None:
            raise cfgmod.ConfigError("config error: transport.ssh_host is required for transport tmux-ssh")
        return TmuxSsh(ssh_bin=tc.ssh_bin, ssh_host=tc.ssh_host, ssh_options=tc.ssh_options, **common)
    if kind == "file":
        if tc.file_dir is None:
            raise cfgmod.ConfigError("config error: transport.file_dir is required for transport file")
        return FileChannel(directory=tc.file_dir, max_pending=tc.file_max_pending)
    if kind == "webhook":
        if tc.webhook_url is None:
            raise cfgmod.ConfigError("config error: transport.webhook_url is required for transport webhook")
        token = cfgmod.read_secret("transport.webhook_token_file", tc.webhook_token_file,
                                   "transport.webhook_token_env", tc.webhook_token_env, environ)
        return WebhookTransport(url=tc.webhook_url, token=token, timeout=config.timing["command_timeout_secs"],
                                opener=opener or make_opener(tc.webhook_proxy))
    if kind == "stdout":
        return StdoutTransport(stream=stream or sys.stdout)
    raise cfgmod.ConfigError("config error: transport.kind must be one of %s" % ", ".join(cfgmod.TRANSPORT_KINDS))
