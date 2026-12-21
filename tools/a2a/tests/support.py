"""Shared test helpers: disk-backed scratch directories, a fake subprocess runner and config builders.

Scratch lives under <repo>/.local-runs/a2a-tests (never /tmp or another tmpfs) and is removed by each test's cleanup.
"""

import io
import json
import os
import shlex
import shutil
import tempfile
import unittest
from unittest import mock
from pathlib import Path  # noqa: F401 - re-exported for the tests

from a2alib import config as cfgmod, proc  # noqa: F401 - cfgmod is re-exported for the tests

TOOLS_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = TOOLS_DIR.parent.parent
SCRATCH_ROOT = REPO_ROOT / ".local-runs" / "a2a-tests"
AGENT_ID = "agent-under-test"
PEER_ID = "peer-agent"
AUTHORITY_ID = "lead-agent"
TARGET = "work:0.1"
SSH_HOST = "peer-alias"
SECRET_VALUE = "s3cr3t-value-for-tests-0123456789"
SECRET_ENV = "A2A_TEST_WEBHOOK_TOKEN"
SSH_SEPARATOR = "--"
WEBHOOK_URL = "https://hooks.example.invalid/a2a"
LOOPBACK_HOST = "127.0.0.1"  # the IPv4 loopback address: test servers listen on this host only, never on a network
PROFILE = {
    "busy_patterns": ["esc to interrupt"],
    "prompt_patterns": ["^\u276f ?(?P<typed>.*)$"],
    "placeholder_patterns": ["Ask anything"],
    "tail_lines": 10,
}


def scratch(test):
    """A fresh private scratch directory for `test`, removed at cleanup."""
    SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
    path = Path(tempfile.mkdtemp(prefix="t-", dir=SCRATCH_ROOT))

    def remove():
        if path.is_relative_to(SCRATCH_ROOT):
            shutil.rmtree(path, ignore_errors=True)

    test.addCleanup(remove)
    return path


def document(root, **sections):
    """A config document with the paths under `root`, overridden per section."""
    doc = {
        "agent": {"id": AGENT_ID},
        "memory": {"bin": "ai-memory", "db": str(root / "a2a.db")},
        "paths": {"state_dir": str(root / "state"), "tmp_dir": str(root / "tmp")},
        "transport": {"kind": "stdout"},
    }
    for name, value in sections.items():
        if value is None:
            doc.pop(name, None)
        else:
            doc[name] = value
    return doc


def write_config(root, doc, name="config.json"):
    """Write `doc` as JSON and return its path."""
    path = root / name
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def make_config(root, **sections):
    """A validated Config from document(root, **sections)."""
    return cfgmod.load_config(write_config(root, document(root, **sections)))


def tmux_sections(kind="tmux"):
    """The transport and profile sections of a pane transport."""
    transport = {"kind": kind, "target": TARGET}
    if kind == "tmux-ssh":
        transport["ssh_host"] = SSH_HOST
    return {"transport": transport, "profile": {"name": "test"}, "profiles": {"test": dict(PROFILE)},
            "timing": {"settle_secs": 0, "idle_wait_secs": 0, "idle_wait_tries": 3, "poll_sleep_secs": 0}}


class FakeRunner:
    """Records every call; answers from a handler(argv, input_bytes) -> RunResult, or exit 0 with no output."""

    def __init__(self, handler=None):
        self.calls = []
        self.handler = handler

    def __call__(self, argv, *, input_bytes=None, timeout):
        if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
            raise AssertionError("argv must be a list of strings: %r" % (argv,))
        self.calls.append((list(argv), input_bytes, timeout))
        if self.handler is None:
            return proc.RunResult(0, b"", b"")
        return self.handler(argv, input_bytes)


def ok(stdout=b""):
    return proc.RunResult(0, stdout, b"")


def failed(code=1):
    return proc.RunResult(code, b"", b"")


class FakePane:
    """A tmux pane: capture-pane returns the screen, load-buffer and paste-buffer put text in the composer, Enter
    submits it unless `stuck` (then the text stays typed)."""

    def __init__(self, glyph="\u276f ", busy=False, typed="", stuck=False, prompt=True):
        self.glyph, self.busy, self.typed, self.stuck, self.prompt = glyph, busy, typed, stuck, prompt
        self.buffer = None
        self.submitted = []
        self.keys = []
        self.argvs = []
        self.fail = 0

    def screen(self):
        lines = ["some output"]
        if self.busy:
            lines.append("working (esc to interrupt)")
        if self.prompt:
            lines.append(self.glyph + self.typed)
        return "\n".join(lines) + "\n"

    def handle(self, argv, input_bytes):
        if self.fail:
            return failed(self.fail)
        if SSH_SEPARATOR in argv:
            argv = shlex.split(argv[-1])
        self.argvs.append(list(argv))
        verbs = [a for a in argv if a in ("capture-pane", "load-buffer", "paste-buffer", "send-keys")]
        verb = verbs[0] if verbs else None
        if verb == "capture-pane":
            return ok(self.screen().encode("utf-8"))
        if verb == "load-buffer":
            self.buffer = input_bytes.decode("utf-8")
            return ok()
        if verb == "paste-buffer":
            self.typed += self.buffer or ""
            self.buffer = None
            return ok()
        if verb == "send-keys":
            self.keys.append(argv[-1])
            if not self.stuck and self.typed:
                self.submitted.append(self.typed)
                self.typed = ""
            return ok()
        return failed(2)


# The real shapes of the ai-memory CLI output at the base this tool targets, written out by hand (never derived from
# the code under test). Source: src/mcp/tools/notify.rs inbox_message (413-466), inbox_envelope (475-489), the
# notify receipt (399-409) and src/cli/crud.rs delete output (361-365), confirmed against a fresh database.
# No attestation field exists in any of them.
REAL_ROW_KEYS = ("access_count", "agent_id", "content", "created_at", "from", "from_agent_id", "id", "metadata",
                 "namespace", "payload", "priority", "subject", "target_agent_id", "tier", "title", "updated_at")
REAL_METADATA_KEYS = ("agent_id", "content_principal", "notify", "subject", "target_agent_id", "version_vector")
REAL_ENVELOPE_KEYS = ("agent_id", "count", "messages", "namespace", "unread_count", "unread_only")
REAL_RECEIPT_KEYS = ("dedup_hit", "delivered_at", "from", "id", "namespace", "subject", "tier", "title", "to")
REAL_DELETE_KEYS = ("archived", "deleted", "id")
INBOX_NAMESPACE = "_messages/agent-under-test"
NOT_FOUND_PREFIX = b"not found: "


def inbox_json(rows, agent_id=AGENT_ID):
    """`inbox --json` output bytes in the real envelope shape."""
    return json.dumps({"agent_id": agent_id, "namespace": INBOX_NAMESPACE, "count": len(rows),
                       "unread_count": len(rows), "unread_only": False, "messages": rows}).encode("utf-8")


def row(row_id, title="title", payload="payload", sender=PEER_ID, priority=5, created="2026-12-21T00:00:00Z",
        **extra):
    """One inbox row in the real shape the CLI prints; `extra` overrides or adds fields."""
    value = {"id": row_id, "from": sender, "title": title, "subject": title, "payload": payload, "content": payload,
             "priority": priority, "tier": "mid", "namespace": INBOX_NAMESPACE,
             "metadata": {"agent_id": sender, "content_principal": sender, "notify": True, "subject": title,
                          "target_agent_id": AGENT_ID, "version_vector": {}},
             "created_at": created, "updated_at": created, "access_count": 0, "agent_id": sender,
             "from_agent_id": sender, "target_agent_id": AGENT_ID}
    value.update(extra)
    return value


def receipt_json(row_id, target=PEER_ID):
    """`notify --json` receipt bytes in the real shape."""
    return json.dumps({"id": row_id, "from": AGENT_ID, "to": target, "namespace": "_messages/" + target,
                       "tier": "mid", "delivered_at": "2026-12-21T00:00:00Z", "title": "t", "subject": "t",
                       "dedup_hit": False}).encode("utf-8")


def delete_json(row_id):
    """`delete --json` output bytes in the real shape (archive-first, never --hard)."""
    return json.dumps({"deleted": True, "id": row_id, "archived": True}).encode("utf-8")


class Store:
    """A fake inbox store with the real CLI semantics: `inbox` lists priority first, then newest first, at most
    --limit rows; `delete <id>` archives the row and answers the real JSON, or exits 1 with `not found: <id>`."""

    REFUSED_EXIT = 2

    def __init__(self, rows=()):
        self.rows = {}
        self.order = {}
        self.deleted = []
        self.listings = 0
        self.refuse_delete = False
        for value in rows:
            self.add(value)

    def add(self, value):
        """A row that arrives now (newer than every row before it)."""
        self.rows[value["id"]] = value
        self.order[value["id"]] = len(self.order)

    def handle(self, argv, input_bytes):
        if "inbox" in argv:
            self.listings += 1
            limit = int(next(a for a in argv if a.startswith("--limit="))[len("--limit="):])
            rows = sorted(self.rows.values(), key=lambda r: (-r["priority"], -self.order[r["id"]]))[:limit]
            return ok(inbox_json(rows))
        if "delete" in argv:
            row_id = argv[-1]
            if self.refuse_delete:
                return proc.RunResult(self.REFUSED_EXIT, b"", b"delete refused")
            if self.rows.pop(row_id, None) is None:
                return proc.RunResult(1, b"", NOT_FOUND_PREFIX + row_id.encode())
            self.deleted.append(row_id)
            return ok(delete_json(row_id))
        return failed(2)


class Stdin:
    """A stand-in for sys.stdin with a binary buffer."""

    def __init__(self, data):
        self.buffer = io.BytesIO(data)


def skip_fsync(case):
    """Make os.fsync a no-op for one test: send-count tests write state thousands of times and test counts, not
    durability (state.write_private's fsync is exercised by every other test)."""
    patcher = mock.patch.object(os, "fsync", lambda _fd: None)
    patcher.start()
    case.addCleanup(patcher.stop)


class ScratchCase(unittest.TestCase):
    """A TestCase with self.root, a private scratch directory."""

    def setUp(self):
        self.root = scratch(self)
