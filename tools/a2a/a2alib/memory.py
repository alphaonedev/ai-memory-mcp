"""The ai-memory CLI verbs the A2A tools use: `notify`, `inbox` and `agents register`.

Every value a message carries is passed in the `--flag=value` form, so text that starts with a dash is never read as
an option. The sender is the configured agent id; the database, key directory and TMPDIR come from config.
"""

import dataclasses
import json
import math

from . import config as cfgmod, proc, text as textmod

MAX_TITLE_CHARS = 512
MAX_PAYLOAD_BYTES = 120000  # below the kernel's per-argument limit (MAX_ARG_STRLEN, 131072)
MAX_INBOX_LIMIT = 500  # the CLI's own cap on `inbox --limit`
MAX_ROW_ID_CHARS = 128
MAX_SENDER_CHARS = 256
NUL = "\x00"
SENDER_FIELD = "from"
SENDER_ECHO_FIELDS = ("from_agent_id",)
ATTESTED_BOOL_FIELD = "sender_attested"
ATTESTED_SENDER_FIELD = "attested_sender"
CLAIMED_TAG = " (claimed)"
UNKNOWN_SENDER = "?"


class MemoryError_(Exception):
    """An ai-memory verb failed or answered something unusable; the message never quotes message text."""


@dataclasses.dataclass(frozen=True)
class Message:
    """One inbox row, normalised. `sender` is None unless the authenticated `from` is well formed and agreed."""

    id: str
    sender: str | None
    attested: bool
    title: str
    content: str
    priority: int
    created_at: str


def base_argv(config):
    """The binary and its global flags."""
    argv = [config.memory_bin]
    if config.memory_db is not None:
        argv.append("--db=%s" % config.memory_db)
    if config.db_passphrase_file is not None:
        argv.append("--db-passphrase-file=%s" % config.db_passphrase_file)
    return argv


def check_agent_id(config, value, what):
    """`value` if it fully matches agent.id_pattern, else MemoryError_."""
    if not isinstance(value, str) or not config.id_re.fullmatch(value):
        raise MemoryError_("%s does not match agent.id_pattern" % what)
    return value


def notify_argv(config, target, title, payload, priority=None, tier=None):
    """The argv of one `notify` from the configured agent to `target`."""
    config.require("agent.id")
    check_agent_id(config, target, "target agent id")
    if not isinstance(title, str) or not title.strip():
        raise MemoryError_("title is empty")
    if len(title) > MAX_TITLE_CHARS:
        raise MemoryError_("title is longer than %d characters" % MAX_TITLE_CHARS)
    if NUL in title or NUL in payload:
        raise MemoryError_("title or payload holds a NUL character")
    if len(payload.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        raise MemoryError_("payload is larger than %d bytes" % MAX_PAYLOAD_BYTES)
    priority = config.notify_priority if priority is None else priority
    if isinstance(priority, bool) or not isinstance(priority, int) or not 1 <= priority <= 10:
        raise MemoryError_("priority must be a whole number between 1 and 10")
    tier = config.notify_tier if tier is None else tier
    if tier not in cfgmod.TIER_CHOICES:
        raise MemoryError_("tier must be one of %s" % ", ".join(cfgmod.TIER_CHOICES))
    return base_argv(config) + ["--agent-id=%s" % config.agent_id, "notify", "--target-agent-id=%s" % target,
                                "--title=%s" % title, "--payload=%s" % payload, "--priority=%d" % priority,
                                "--tier=%s" % tier, "--json"]


def inbox_argv(config, limit, unread_only):
    """The argv of one `inbox` listing for the configured agent."""
    config.require("agent.id")
    argv = base_argv(config) + ["inbox", "--agent-id=%s" % config.agent_id]
    if unread_only:
        argv.append("--unread-only")
    return argv + ["--limit=%d" % limit, "--json"]


def register_argv(config):
    """The argv of `agents register` for the configured agent."""
    config.require("agent.id")
    argv = base_argv(config) + ["agents", "register", "--agent-id=%s" % config.agent_id,
                                "--agent-type=%s" % config.agent_type]
    if config.capabilities:
        argv.append("--capabilities=%s" % ",".join(config.capabilities))
    return argv


def run_verb(runner, config, verb, argv):
    """Run one verb; its stdout on exit 0, else MemoryError_ naming the verb and the exit code."""
    try:
        result = runner(argv, input_bytes=None, timeout=config.timing["command_timeout_secs"])
    except proc.RunnerError as exc:
        raise MemoryError_("%s failed: %s" % (verb, exc)) from None
    if result.returncode != 0:
        raise MemoryError_("%s failed: exit %d" % (verb, result.returncode))
    return result.stdout


def send_notify(runner, config, target, title, payload, priority=None, tier=None):
    """Send one message; the new row id when the CLI reports one, else ''."""
    out = run_verb(runner, config, "notify", notify_argv(config, target, title, payload, priority, tier))
    try:
        doc = json.loads(out.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return ""
    row_id = doc.get("id") if isinstance(doc, dict) else None
    return row_id if isinstance(row_id, str) and len(row_id) <= MAX_ROW_ID_CHARS else ""


def authenticated_sender(row, config):
    """The row's authenticated `from` when it is a well-formed id that every echo field agrees with, else None."""
    sender = row.get(SENDER_FIELD)
    if not isinstance(sender, str) or len(sender) > MAX_SENDER_CHARS or not config.id_re.fullmatch(sender):
        return None
    for field in SENDER_ECHO_FIELDS:
        echo = row.get(field)
        if echo is not None and echo != sender:
            return None
    return sender


def sender_attested(row, sender):
    """True only when the store marks the sender as attested; a self-asserted header never counts."""
    if sender is None:
        return False
    if row.get(ATTESTED_BOOL_FIELD) is True:
        return True
    attested = row.get(ATTESTED_SENDER_FIELD)
    return isinstance(attested, str) and attested == sender


def parse_message(row, config):
    """One Message from an inbox row, or None when the row has no usable id."""
    if not isinstance(row, dict):
        return None
    row_id = row.get("id")
    if not isinstance(row_id, str) or not row_id or len(row_id) > MAX_ROW_ID_CHARS:
        return None
    sender = authenticated_sender(row, config)
    priority = row.get("priority")
    if isinstance(priority, bool) or not isinstance(priority, (int, float)) or not math.isfinite(priority):
        priority = cfgmod.DEFAULT_PRIORITY
    content = row.get("payload")
    if not isinstance(content, str):
        content = row.get("content") if isinstance(row.get("content"), str) else ""
    title = row.get("title") if isinstance(row.get("title"), str) else ""
    created = row.get("created_at") if isinstance(row.get("created_at"), str) else ""
    return Message(id=row_id, sender=sender, attested=sender_attested(row, sender), title=title, content=content,
                   priority=min(10, max(1, int(priority))), created_at=created)


def parse_inbox(raw, config):
    """Messages from `inbox --json` output; MemoryError_ when the envelope is not this agent's inbox."""
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise MemoryError_("inbox output is not JSON") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("messages"), list):
        raise MemoryError_("inbox output is not an inbox envelope")
    if doc.get("agent_id") not in (None, config.agent_id):
        raise MemoryError_("inbox envelope agent_id is not the configured agent.id")
    return [m for m in (parse_message(row, config) for row in doc["messages"]) if m is not None]


def read_inbox(runner, config, unread_only=True, limit=None):
    """This agent's inbox, as Messages."""
    limit = config.timing["inbox_limit"] if limit is None else limit
    return parse_inbox(run_verb(runner, config, "inbox", inbox_argv(config, limit, unread_only)), config)


def format_sender(message):
    """The sender as shown to a reader: '?' when unknown, '<id> (claimed)' unless store-attested."""
    if message.sender is None:
        return UNKNOWN_SENDER
    sender = textmod.one_line(message.sender)  # a permissive agent.id_pattern must not let a sender break a line
    return sender if message.attested else sender + CLAIMED_TAG
