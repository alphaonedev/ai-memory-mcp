"""Delivery transports behind one protocol: send(text), is_idle(), capture().

Implementations: tmux on this host, tmux on a peer over ssh, a file channel, stdout and a webhook. Message text never
reaches a command line: tmux gets it on stdin (load-buffer), ssh carries it on stdin too and its remote command is
built only from config values, each quoted. Text is sanitised (no newline, ESC or other control character) first.
"""

import itertools
import json
import os
import shlex
import sys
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
_SEQ = itertools.count()


class TransportError(Exception):
    """A delivery failed; the message names the transport and the step, never the text or a secret."""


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

    def _tmux(self, step, args, input_bytes=None):
        raise NotImplementedError

    def capture(self):
        result = self._tmux("capture", ["capture-pane", "-p", "-J", "-t", self.target, "-S", CAPTURE_HISTORY_LINES])
        return result.stdout.decode("utf-8", "replace")

    def state(self):
        """The pane state through the profile; a failed capture reads EMPTY."""
        try:
            captured = self.capture()
        except TransportError:
            return busy.PaneState.EMPTY
        return busy.classify_pane(captured, self.profile, self.timing["capture_limit_chars"])

    def is_idle(self):
        return self.state() is busy.PaneState.IDLE

    def paste(self, text):
        """Put the sanitised text in the composer without submitting it."""
        clean = textmod.sanitize(text)
        self._tmux("load-buffer", ["load-buffer", "-b", BUFFER_NAME, "-"], clean.encode("utf-8"))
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
        name = "%020d-%d-%d%s" % (time.time_ns(), os.getpid(), next(_SEQ), FILE_SUFFIX)
        try:
            state.write_private(self.directory / name, (textmod.sanitize(text) + "\n").encode("utf-8"))
        except (OSError, state.StateError) as exc:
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
        try:
            self.stream.write(textmod.sanitize(text) + "\n")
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


def default_opener(request, timeout):
    """POST `request` without following redirects; the HTTP status."""
    opener = urllib.request.build_opener(_NoRedirect)
    with opener.open(request, timeout=timeout) as response:
        return response.status


class WebhookTransport:
    """POST {"text": ...} to the configured URL. The URL comes from config only, the token from a file or variable."""

    kind = "webhook"

    def __init__(self, *, url, token, timeout, opener=default_opener):
        self._url, self._token, self.timeout, self.opener = url, token, timeout, opener

    def __repr__(self):
        return "WebhookTransport(url=<config>, token=%s)" % ("<set>" if self._token else "<unset>")

    def send(self, text):
        body = json.dumps({"text": textmod.sanitize(text)}).encode("utf-8")
        headers = {"Content-Type": JSON_TYPE}
        if self._token:
            headers["Authorization"] = BEARER + self._token
        request = urllib.request.Request(self._url, data=body, headers=headers, method="POST")
        try:
            status = self.opener(request, self.timeout)
        except urllib.error.HTTPError as exc:
            raise TransportError("webhook send failed: HTTP %d" % exc.code) from None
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
                                opener=opener or default_opener)
    if kind == "stdout":
        return StdoutTransport(stream=stream or sys.stdout)
    raise cfgmod.ConfigError("config error: transport.kind must be one of %s" % ", ".join(cfgmod.TRANSPORT_KINDS))
