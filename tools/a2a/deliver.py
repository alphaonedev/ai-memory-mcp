#!/usr/bin/env python3
"""The A2A deliverer: read this agent's inbox and hand each new message to the agent through one transport.

One program for every target: transport.kind (or --transport) picks tmux on this host, tmux on a peer over ssh, a
file channel, stdout or a webhook. Per message: an optional triage hook ([triage]) decides deliver now, fold into the
status digest, or log as noise; any triage failure or doubt means deliver. Title leads and high priorities skip
triage; no sender does, because the store attests no sender yet (issue #9345) and a sender id is only a claim. A notice is typed only into an idle agent; otherwise the message waits for the
next round. A message is marked seen only after it is delivered, queued in the digest or logged as noise, so nothing
is lost when the process stops. Only one deliverer runs per state directory (a lock file).

The inbox lists priority first, then newest first, at most timing.inbox_limit rows, with no offset, so each handled
message is acknowledged: a private copy is held under <state_dir>/held (inbox_read.py --id reads it), then the row
is deleted, which archives it. A refused delete is retried each round; the id stays seen, so it is never sent twice,
and seen ids the inbox still lists are never trimmed (config refuses timing.seen_max_ids < timing.inbox_limit).

Notice: "[A2A] from <sender> p<priority> id <id>: <title> | <content>", cut to timing.pane_limit_chars with a pointer
to inbox_read.py --id for the whole message.

Triage and logs never see a suspicious body. Before a triage hook runs, the title and body pass a deliberately broad
credential detector; a message it flags (or cannot check) is withheld from the hook and delivered at once with the
reason "triage: withheld (suspicion)". The hook is an external program and its input may be logged or kept elsewhere,
so a message that might hold a secret never reaches it; some ordinary messages are withheld too and simply delivered.
The logs (<state_dir>/deliver.log, noise.log) and every error line hold metadata only: the message id, the claimed
sender, the byte length and a SHA-256 prefix of "<title>\n<content>", and the decision. No title or body text is ever
logged, and no option turns body logging on; read a message whole with inbox_read.py --id.

A failed round (memory, state, transport, runner or OS error) is logged as round-failed and the loop goes on. SIGTERM
or SIGINT stops the loop: a sleep between rounds ends within STOP_POLL_SECS, a running round first finishes (each of
its steps is bounded by timing.command_timeout_secs), then "stopped" is logged and the pid file is removed (it is
removed on every exit from the loop).

Exit codes: 0 done (--once) or stopped by SIGTERM or SIGINT, 1 runtime failure (in --once, or before the loop starts)
or another deliverer holds the lock, 2 config or usage error.
"""

import fcntl
import os
import signal
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import hashlib  # noqa: E402

from a2alib import cli, config as cfgmod, memory, pidfile, state, text as textmod, transport as tmod  # noqa: E402
from a2alib import held  # noqa: E402

READS = ("agent.id", "agent.id_pattern", "memory.bin", "memory.db", "memory.key_dir", "memory.db_passphrase_file",
         "paths.state_dir", "paths.tmp_dir", "transport.kind", "transport.target", "transport.tmux_bin",
         "transport.ssh_bin", "transport.ssh_host", "transport.ssh_options", "transport.file_dir",
         "transport.file_max_pending", "transport.webhook_url", "transport.webhook_token_file",
         "transport.webhook_token_env", "transport.webhook_allow_http", "transport.webhook_token_in_clear",
         "transport.webhook_proxy", "profile.name", "profile.file",
         "profiles.<name>", "triage.kind", "triage.command", "triage.confidence_floor", "triage.noise_floor",
         "authority.senders", "authority.bypass_leads", "authority.bypass_priority", "timing.pane_limit_chars",
         "timing.capture_limit_chars", "timing.digest_max_items", "timing.digest_flush_secs",
         "timing.poll_sleep_secs", "timing.settle_secs", "timing.command_timeout_secs",
         "timing.triage_timeout_secs", "timing.inbox_limit", "timing.seen_max_ids")
SEEN_FILE = "seen.json"
DIGEST_FILE = "digest.json"
NOISE_LOG = "noise.log"
DELIVER_LOG = "deliver.log"
LOCK_FILE = "deliver.lock"
NOTICE_PREFIX = "[A2A] "
DIGEST_PREFIX = "[A2A digest] "
CUT_MARK = " [CUT; read it whole: inbox_read.py --id %s]"
DIGEST_ITEM_MAX_CHARS = 600
LOG_FIELD_MAX_CHARS = 300
BODY_SEPARATOR = "\n"
SHA_PREFIX_CHARS = 12
TRIAGE_OFF = "none"
# The actions a2alib.triage.decide returns; tests pin them equal to triage's own constants.
DELIVER = "deliver"
DIGEST = "digest"
NOISE = "noise"
NO_TRIAGE = (DELIVER, "no-triage")
STOP_SIGNALS = (signal.SIGTERM, signal.SIGINT)
STOP_POLL_SECS = 0.2


class LockHeld(Exception):
    """Another deliverer owns this state directory."""


def notice(message, limit):
    """The one line typed for a message."""
    line = textmod.one_line("%sfrom %s p%d id %s: %s | %s" % (NOTICE_PREFIX, memory.format_sender(message),
                                                              message.priority, message.id, message.title,
                                                              message.content))
    return textmod.cut(line, limit, CUT_MARK % textmod.one_line(message.id))


def digest_line(items, limit):
    """One line for queued status items."""
    parts = [textmod.cut(textmod.one_line("%s from %s: %s" % (i["id"], i["sender"], i["title"])),
                         DIGEST_ITEM_MAX_CHARS, "...") for i in items]
    return textmod.cut("%s%d status: %s" % (DIGEST_PREFIX, len(items), "; ".join(parts)), limit, " [CUT]")


def log_field(value):
    return textmod.cut(textmod.one_line(value), LOG_FIELD_MAX_CHARS, "...")


def body_meta(message):
    """Metadata that names a message in a log without any of its text: id, sender, byte length, SHA-256 prefix."""
    body = (message.title + BODY_SEPARATOR + message.content).encode("utf-8", "surrogatepass")
    return "id=%s from=%s bytes=%d sha=%s" % (log_field(message.id), log_field(memory.format_sender(message)),
                                             len(body), hashlib.sha256(body).hexdigest()[:SHA_PREFIX_CHARS])


def load_triage(config, runner):
    """(classify, decide) for the configured hook, or None when triage.kind is none.

    a2alib.triage (and its detector) is imported only when a hook is configured."""
    if config.triage.kind == TRIAGE_OFF:
        return None
    from a2alib import triage  # noqa: PLC0415 - imported only when a hook is configured

    return triage.Triage(config, runner).classify, triage.decide


class Deliverer:
    """One deliverer bound to a config, a runner, a transport and a clock."""

    def __init__(self, config, runner, target, now=time.time):
        config.require("agent.id", "paths.state_dir")
        self.config, self.runner, self.target, self.now = config, runner, target, now
        self.state_dir = state.private_dir(config.state_dir)
        self.triage = load_triage(config, runner)
        self.timing = config.timing
        self.decisions = {}  # id -> (action, reason): a deferred message is not triaged again
        self.ack_failed = set()  # ids whose refused delete is already logged
        self.listing_full = False  # logged once per stretch of full, all-handled listings

    def path(self, name):
        return self.state_dir / name

    def log(self, event, message=None, reason=""):
        fields = [time.strftime("%Y-%m-%dT%H:%M:%S"), event]
        if message is not None:
            fields.append(body_meta(message))
        if reason:
            fields.append("reason=" + log_field(reason))
        state.append_line(self.path(DELIVER_LOG), " ".join(fields))

    def load_seen(self):
        seen = state.read_json(self.path(SEEN_FILE), [])
        if not isinstance(seen, list) or not all(isinstance(s, str) for s in seen):
            raise state.StateError("state error: %s is not a list of ids" % self.path(SEEN_FILE))
        return seen

    def save_seen(self, seen, listed):
        """Write `seen`, bounded by timing.seen_max_ids, dropping the oldest ids the inbox no longer lists first.

        An id the inbox still lists is never forgotten while another can go: forgetting it would send it again.
        Config guarantees seen_max_ids >= inbox_limit >= len(listed), so every listed id always fits."""
        cap = self.timing["seen_max_ids"]
        excess = len(seen) - cap
        if excess > 0:
            kept = []
            for row_id in seen:
                if excess > 0 and row_id not in listed:
                    excess -= 1
                    continue
                kept.append(row_id)
            seen[:] = kept[-cap:]
        state.write_json(self.path(SEEN_FILE), seen)

    def acknowledge(self, message):
        """Hold a private copy of a handled message, then delete (archive) its inbox row so newer rows are listed.

        No delete without a held copy: a hold failure raises StateError. A refused delete is logged once per id
        and retried next round (the id stays seen, so the message is never sent twice)."""
        if not held.is_held(self.state_dir, message.id):
            held.hold(self.state_dir, message)
        try:
            memory.acknowledge(self.runner, self.config, message.id)
        except memory.MemoryError_ as exc:
            if message.id not in self.ack_failed:
                if len(self.ack_failed) >= self.timing["seen_max_ids"]:
                    self.ack_failed.clear()
                self.ack_failed.add(message.id)
                self.log("ack-failed", message, str(exc))
            return False
        self.ack_failed.discard(message.id)
        return True

    def load_digest(self):
        digest = state.read_json(self.path(DIGEST_FILE), {"since": None, "items": []})
        if not isinstance(digest, dict) or not isinstance(digest.get("items"), list):
            raise state.StateError("state error: %s is not a digest queue" % self.path(DIGEST_FILE))
        return digest

    def flush_digest(self, digest, force=False):
        """Send the digest when it is full or old and the agent is idle; True when the queue is empty afterwards."""
        items = digest["items"]
        if not items:
            return True
        age = self.now() - (digest.get("since") or self.now())
        due = force or len(items) >= self.timing["digest_max_items"] or age >= self.timing["digest_flush_secs"]
        if not due or not self.target.is_idle():
            return False
        self.target.send(digest_line(items, self.timing["pane_limit_chars"]))
        state.write_json(self.path(DIGEST_FILE), {"since": None, "items": []})
        self.log("digest-sent", reason="%d items" % len(items))
        return True

    def handle(self, message, digest):
        """Deliver, queue or log one message; True when it is handled (safe to mark seen)."""
        if message.id not in self.decisions:
            if len(self.decisions) >= self.timing["seen_max_ids"]:
                self.decisions.clear()
            if self.triage is None:
                self.decisions[message.id] = NO_TRIAGE
            else:
                classify, decide = self.triage
                self.decisions[message.id] = decide(message, classify(message.title, message.content), self.config)
        action, reason = self.decisions[message.id]
        if action == NOISE:
            state.append_line(self.path(NOISE_LOG), "%s %s %s" % (time.strftime("%Y-%m-%dT%H:%M:%S"),
                                                                 body_meta(message), log_field(reason)))
            self.log("noise", message, reason)
            return True
        if action == DIGEST:
            if not digest["items"]:
                digest["since"] = self.now()
            digest["items"].append({"id": message.id, "sender": memory.format_sender(message),
                                    "title": textmod.one_line(message.title)[:DIGEST_ITEM_MAX_CHARS]})
            state.write_json(self.path(DIGEST_FILE), digest)
            self.log("digest-queued", message, reason)
            return True
        if not self.target.is_idle():
            # A pane that could not be read is named as such (the transport's own error, metadata only), so a dead
            # pane or a missing tmux is not logged as a busy agent forever.
            capture_error = getattr(self.target, "capture_error", None)
            self.log("deferred", message, "agent not idle (%s)" % capture_error if capture_error else "agent not idle")
            return False
        self.target.send(notice(message, self.timing["pane_limit_chars"]))
        self.log("delivered", message, reason)
        return True

    def round(self):
        """One pass over the inbox; the number of messages handled."""
        seen = self.load_seen()
        seen_set = set(seen)
        digest = self.load_digest()
        handled = 0
        messages = memory.read_inbox(self.runner, self.config)
        listed = {m.id for m in messages}
        for message in sorted(messages, key=lambda m: (m.created_at, m.id)):
            if message.id in seen_set:
                self.acknowledge(message)  # handled before; its delete failed then
                continue
            try:
                done = self.handle(message, digest)
            except tmod.TransportError as exc:
                self.log("send-failed", message, str(exc))
                break
            if done:
                self.decisions.pop(message.id, None)
                seen.append(message.id)
                seen_set.add(message.id)
                self.save_seen(seen, listed)
                handled += 1
                self.acknowledge(message)
        full = len(messages) >= self.timing["inbox_limit"] and listed <= seen_set
        if full and not self.listing_full:
            self.log("listing-full", reason="every listed row is handled but not yet deleted")
        self.listing_full = full
        try:
            self.flush_digest(digest)
        except tmod.TransportError as exc:
            self.log("send-failed", reason=str(exc))
        return handled


def acquire_lock(state_dir):
    """An open, exclusively locked file in state_dir; LockHeld when another deliverer has it."""
    fd = os.open(Path(state_dir) / LOCK_FILE, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), state.FILE_MODE)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise LockHeld("another deliverer holds %s" % (Path(state_dir) / LOCK_FILE)) from None
    return fd


class StopFlag:
    """A stop request set from a signal handler. It takes no lock (a handler that waits on a lock the interrupted
    code holds would hang), and wait() sleeps in short slices so a set flag is seen within STOP_POLL_SECS."""

    def __init__(self):
        self.requested = False

    def set(self):
        self.requested = True

    def is_set(self):
        return self.requested

    def wait(self, seconds):
        deadline = time.monotonic() + seconds
        while not self.requested:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(STOP_POLL_SECS, remaining))
        return self.requested


def note(deliverer, stderr, event, reason=""):
    """Log one event; when the log itself cannot be written, say so on stderr and go on."""
    try:
        deliverer.log(event, reason=reason)
    except (OSError, state.StateError) as exc:
        try:
            stderr.write(cli.ERROR_PREFIX + "%s (log write failed: %s)\n" % (event, type(exc).__name__))
        except (OSError, ValueError):
            pass


def serve(deliverer, stop, stderr=None):
    """Run rounds until `stop` is set. A runtime failure in a round (memory, state, transport, runner or OS error) is
    logged as round-failed and the next round runs after timing.poll_sleep_secs; it never ends the loop."""
    stderr = stderr or sys.stderr
    while not stop.is_set():
        try:
            deliverer.round()
        except cli.RUNTIME_ERRORS as exc:
            note(deliverer, stderr, "round-failed", str(exc))
        if stop.is_set():
            break
        stop.wait(deliverer.timing["poll_sleep_secs"])


def build_parser():
    parser = cli.make_parser(__doc__, READS)
    parser.add_argument("--once", action="store_true", help="run one round and exit")
    parser.add_argument("--transport", choices=cfgmod.TRANSPORT_KINDS, help="override transport.kind")
    return parser


def main(argv=None, stderr=None):
    stderr = stderr or sys.stderr
    args = build_parser().parse_args(argv)
    stop = StopFlag()

    def body(_argv):
        config = cli.load(args)
        config.require("agent.id", "paths.state_dir")
        runner = cli.runner_for(config)
        target = tmod.build_transport(config, kind=args.transport, runner=runner)
        deliverer = Deliverer(config, runner, target)
        try:
            lock_fd = acquire_lock(deliverer.state_dir)
        except LockHeld as exc:
            stderr.write(cli.ERROR_PREFIX + "%s\n" % exc)
            return cli.EXIT_RUNTIME
        try:
            if args.once:
                deliverer.round()
                return cli.EXIT_OK
            for signum in STOP_SIGNALS:
                signal.signal(signum, lambda *_: stop.set())
            pidfile.write(deliverer.state_dir, os.getpid(), pidfile.start_token(os.getpid(), runner) or "")
            try:
                deliverer.log("started", reason="transport %s" % target.kind)
                serve(deliverer, stop, stderr)
                note(deliverer, stderr, "stopped")
            finally:
                pidfile.remove(deliverer.state_dir)
            return cli.EXIT_OK
        finally:
            os.close(lock_fd)

    return cli.run_main(body, argv, stderr)


if __name__ == "__main__":
    sys.exit(main())
