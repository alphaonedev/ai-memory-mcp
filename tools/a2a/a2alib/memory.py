"""The ai-memory CLI verbs the A2A tools use: `notify`, `inbox`, `delete` and `agents register`.

Every value a message carries is passed in the `--flag=value` form, so text that starts with a dash is never read as
an option. The caller is the configured agent id, passed as the CLI's global `--agent-id` flag before the verb; the
database, key directory and TMPDIR come from config.

Wire facts at the ai-memory base this was written against (the tests' fixtures carry the same shapes):
- an inbox row names its sender in `from`, `agent_id`, `metadata.agent_id` and `from_agent_id`; all four are the
  `--agent-id` the sender passed. No row field attests a sender, so no sender is ever treated as attested here and
  authority senders never skip triage until the store attests senders (see README, "Sender authority").
- `inbox` lists priority first, then newest first, at most `--limit` rows, with no offset and no read marker
  (`--unread-only` narrows nothing), so a handled message leaves the listing only through `delete`, which archives
  it (it stays restorable) and answers `{"deleted": true, "id": <id>, "archived": true}`.
"""

import dataclasses
import json
import math
import unicodedata

from . import config as cfgmod, proc, text as textmod

MAX_TITLE_CHARS = 512
MAX_PAYLOAD_BYTES = 120000  # below the kernel's per-argument limit (MAX_ARG_STRLEN, 131072)
MAX_INBOX_LIMIT = 500  # the CLI's own cap on `inbox --limit`
MAX_ROW_ID_CHARS = 128
MAX_SENDER_CHARS = 256
NUL = "\x00"
SENDER_FIELD = "from"
SENDER_ECHO_FIELDS = ("from_agent_id", "agent_id")
METADATA_FIELD = "metadata"
METADATA_SENDER_FIELD = "agent_id"
CLAIMED_TAG = " (claimed)"
UNKNOWN_SENDER = "?"
DELETE_ID_ERROR = "row id cannot be passed to delete"
DELETE_UNCONFIRMED = "delete output does not confirm the row was archived"
NOT_FOUND_PREFIX = b"not found: "
NOT_FOUND_EXIT = 1


class MemoryError_(Exception):
    """An ai-memory verb failed or answered something unusable; the message never quotes message text."""


@dataclasses.dataclass(frozen=True)
class Message:
    """One inbox row, normalised. `sender` is None unless `from` is well formed and every echo of it agrees.

    `attested` is always False from parse_message: the store attests no sender (fail closed)."""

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


def caller_argv(config):
    """The binary, its global flags and the caller's global `--agent-id`; every verb starts with this."""
    config.require("agent.id")
    return base_argv(config) + ["--agent-id=%s" % config.agent_id]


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
    return caller_argv(config) + ["notify", "--target-agent-id=%s" % target, "--title=%s" % title,
                                  "--payload=%s" % payload, "--priority=%d" % priority, "--tier=%s" % tier, "--json"]


def inbox_argv(config, limit):
    """The argv of one `inbox` listing for the configured agent (every row it holds, up to `limit`)."""
    return caller_argv(config) + ["inbox", "--limit=%d" % limit, "--json"]


def register_argv(config):
    """The argv of `agents register` for the configured agent; the verb's own --agent-id names who registers."""
    argv = caller_argv(config) + ["agents", "register", "--agent-id=%s" % config.agent_id,
                                  "--agent-type=%s" % config.agent_type]
    if config.capabilities:
        argv.append("--capabilities=%s" % ",".join(config.capabilities))
    return argv


def deletable_id(row_id):
    """True when `row_id` can only be read as the positional id of `delete`: a short str with no leading dash and
    no control, format, surrogate, private-use or unassigned character."""
    if not isinstance(row_id, str) or not row_id or len(row_id) > MAX_ROW_ID_CHARS or row_id.startswith("-"):
        return False
    return not any(unicodedata.category(ch).startswith("C") or ch in "\u2028\u2029" for ch in row_id)


def delete_argv(config, row_id):
    """The argv of one archive-first `delete` of an inbox row (never --hard)."""
    argv = caller_argv(config)
    if not deletable_id(row_id):
        raise MemoryError_(DELETE_ID_ERROR)
    return argv + ["--json", "delete", row_id]


def acknowledge(runner, config, row_id):
    """Archive one handled inbox row so it leaves the listing; True when the store confirms it or no longer holds it.

    MemoryError_ on any other answer, so the caller keeps the row and retries next round."""
    argv = delete_argv(config, row_id)
    try:
        result = runner(argv, input_bytes=None, timeout=config.timing["command_timeout_secs"])
    except proc.RunnerError as exc:
        raise MemoryError_("delete failed: %s" % exc) from None
    if result.returncode == NOT_FOUND_EXIT and result.stderr.strip() == NOT_FOUND_PREFIX + row_id.encode("utf-8"):
        return True
    if result.returncode != 0:
        raise MemoryError_("delete failed: exit %d" % result.returncode)
    try:
        doc = json.loads(result.stdout.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise MemoryError_(DELETE_UNCONFIRMED) from None
    if not isinstance(doc, dict) or doc.get("deleted") is not True or doc.get("archived") is not True \
            or doc.get("id") != row_id:
        raise MemoryError_(DELETE_UNCONFIRMED)
    return True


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


def claimed_sender(row, config):
    """The row's `from` when it is a well-formed id that every echo of it agrees with, else None.

    It is the id the sender claimed with --agent-id; the store does not attest it."""
    sender = row.get(SENDER_FIELD)
    if not isinstance(sender, str) or len(sender) > MAX_SENDER_CHARS or not config.id_re.fullmatch(sender):
        return None
    echoes = [row.get(field) for field in SENDER_ECHO_FIELDS]
    metadata = row.get(METADATA_FIELD)
    if metadata is not None:
        if not isinstance(metadata, dict):
            return None
        echoes.append(metadata.get(METADATA_SENDER_FIELD))
    if any(echo is not None and echo != sender for echo in echoes):
        return None
    return sender


def parse_message(row, config):
    """One Message from an inbox row, or None when the row has no usable id."""
    if not isinstance(row, dict):
        return None
    row_id = row.get("id")
    if not isinstance(row_id, str) or not row_id or len(row_id) > MAX_ROW_ID_CHARS:
        return None
    sender = claimed_sender(row, config)
    priority = row.get("priority")
    if isinstance(priority, bool) or not isinstance(priority, (int, float)) or not math.isfinite(priority):
        priority = cfgmod.DEFAULT_PRIORITY
    content = row.get("payload")
    if not isinstance(content, str):
        content = row.get("content") if isinstance(row.get("content"), str) else ""
    title = row.get("title") if isinstance(row.get("title"), str) else ""
    created = row.get("created_at") if isinstance(row.get("created_at"), str) else ""
    return Message(id=row_id, sender=sender, attested=False, title=title, content=content,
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


def read_inbox(runner, config, limit=None):
    """This agent's inbox, as Messages."""
    limit = config.timing["inbox_limit"] if limit is None else limit
    return parse_inbox(run_verb(runner, config, "inbox", inbox_argv(config, limit)), config)


def format_sender(message):
    """The sender as shown to a reader: '?' when unknown, else '<id> (claimed)' (the store attests no sender)."""
    if message.sender is None:
        return UNKNOWN_SENDER
    sender = textmod.one_line(message.sender)  # a permissive agent.id_pattern must not let a sender break a line
    return sender + CLAIMED_TAG
