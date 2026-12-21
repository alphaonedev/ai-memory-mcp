"""Message text goes to the configured transport and nowhere else (#10784 class C, end to end).

Each case runs `deliver.py --once` as a real child process with a fake ai-memory over one delivery path (every
transport, a transport that fails, a store that answers garbage, fails or refuses the acknowledgement, text that cannot
be encoded, credential-shaped text). Sentinel words are planted in the title and the body. Afterwards no sentinel may
appear in stderr, in stdout (unless stdout is the transport), in any file the deliverer wrote outside the held copies
and the file channel, or in anything handed to the store program: the store gets ids and flags, never the text.
"""

import json
import stat
import subprocess
import sys
import unittest

from tests import support

TITLE = "zebra quill marmot"
BODY = "orchid lantern vellum"
CREDENTIAL_BODY = BODY + " password=hunter2x"
SENTINELS = ("zebra", "quill", "marmot", "orchid", "lantern", "vellum", "hunter2x")
RUN_TIMEOUT_SECS = 120
COMMAND_TIMEOUT_SECS = 5
CLOSED_PORT = 9  # the discard port: nothing listens there on a test host
CLOSED_PORT_URL = "https://%s:%d/a2a" % (support.LOOPBACK_HOST, CLOSED_PORT)
FAKE_MEMORY = "fake-ai-memory"
MODE_FILE = "mode.txt"
ROWS_FILE = "rows.json"
CALLS_FILE = "store-calls.jsonl"
CHANNEL_DIR = "channel"
# Files the test itself writes (inputs and the store's record of its calls); they are not the deliverer's output.
TEST_FILES = (FAKE_MEMORY, MODE_FILE, ROWS_FILE, CALLS_FILE, "config.json")

FAKE_MEMORY_SOURCE = '''
import json, pathlib, sys
here = pathlib.Path(__file__).resolve().parent
mode = (here / "%(mode)s").read_text().split()
rows = json.loads((here / "%(rows)s").read_text())
argv = sys.argv[1:]
stdin = sys.stdin.buffer.read() if not sys.stdin.isatty() else b""
with open(here / "%(calls)s", "a", encoding="utf-8") as calls:
    calls.write(json.dumps({"argv": argv, "stdin": stdin.decode("utf-8", "replace")}) + "\\n")
text = rows[0]["title"] + " " + rows[0]["payload"]
if "inbox" in argv:
    if "inbox-garbage" in mode:
        sys.stdout.write("not json: " + text)
        sys.exit(0)
    if "inbox-fail" in mode:
        sys.stderr.write("boom " + text + "\\n")
        sys.exit(3)
    print(json.dumps({"agent_id": "%(agent)s", "messages": rows}))
    sys.exit(0)
if "delete" in argv:
    if "delete-fail" in mode:
        sys.stderr.write("refused " + text + "\\n")
        sys.exit(2)
    print(json.dumps({"deleted": True, "archived": True, "id": argv[-1]}))
sys.exit(0)
''' % {"mode": MODE_FILE, "rows": ROWS_FILE, "calls": CALLS_FILE, "agent": support.AGENT_ID}


def stdout_transport(case):
    return {"kind": "stdout"}


def file_transport(case):
    (case / CHANNEL_DIR).mkdir(exist_ok=True, mode=0o700)
    return {"kind": "file", "file_dir": str(case / CHANNEL_DIR)}


def unusable_dir_transport(case):
    # The channel directory sits under a regular file, so it can never be made: every send fails.
    return {"kind": "file", "file_dir": str(case / MODE_FILE / "channel")}


def closed_port_webhook(case):
    return {"kind": "webhook", "webhook_url": CLOSED_PORT_URL}


def missing_tmux(case):
    return {"kind": "tmux", "target": support.TARGET, "tmux_bin": str(case / "no-tmux")}


# name, store modes, transport, body, number of notices the transport must hold after the round, and the trace (in
# the log or on stderr) that proves the round took this path
CASES = (
    ("stdout", (), stdout_transport, BODY, None, " delivered id=m1 "),
    ("file", (), file_transport, BODY, 1, " delivered id=m1 "),
    ("file-credential-shaped", (), file_transport, CREDENTIAL_BODY, 1, " delivered id=m1 "),
    ("file-dir-unusable", (), unusable_dir_transport, BODY, None, "error: Not a directory"),
    ("webhook-closed-port", (), closed_port_webhook, BODY, None, " send-failed id=m1 "),
    ("tmux-bin-missing", (), missing_tmux, BODY, None, "reason=agent not idle (tmux capture failed: "),
    ("inbox-garbage", ("inbox-garbage",), file_transport, BODY, 0, "inbox output is not JSON"),
    ("inbox-fail", ("inbox-fail",), file_transport, BODY, 0, "inbox failed: exit 3"),
    ("delete-fail", ("delete-fail",), file_transport, BODY, 1, " ack-failed id=m1 "),
    ("surrogate-body", (), file_transport, BODY + " \ud800", 0, " send-failed id=m1 "),
)


class TextConfinementTest(support.ScratchCase):
    def run_case(self, name, modes, transport, body):
        case = self.root / name
        (case / "tmp").mkdir(parents=True, mode=0o700)
        (case / MODE_FILE).write_text(" ".join(modes), encoding="utf-8")
        (case / ROWS_FILE).write_text(json.dumps([support.row("m1", title=TITLE, payload=body)]),
                                      encoding="utf-8", errors="surrogatepass")
        memory = case / FAKE_MEMORY
        memory.write_text("#!%s -I\n%s" % (sys.executable, FAKE_MEMORY_SOURCE), encoding="utf-8")
        memory.chmod(stat.S_IRWXU)
        doc = {"agent": {"id": support.AGENT_ID},
               "memory": {"bin": str(memory), "db": str(case / "a2a.db")},
               "paths": {"state_dir": str(case / "state"), "tmp_dir": str(case / "tmp")},
               "transport": transport(case),
               "timing": {"command_timeout_secs": COMMAND_TIMEOUT_SECS}}
        if doc["transport"]["kind"] == "tmux":
            doc.update(support.tmux_sections("tmux"))
            doc["transport"]["tmux_bin"] = str(case / "no-tmux")
        support.write_config(case, doc)
        env = {"PATH": "/usr/bin:/bin", "TMPDIR": str(case / "tmp"), "HOME": str(case)}
        done = subprocess.run([sys.executable, "-I", str(support.TOOLS_DIR / "deliver.py"), "--config",
                               str(case / "config.json"), "--once"], capture_output=True, timeout=RUN_TIMEOUT_SECS,
                              env=env, check=False)
        return case, done

    def deliverer_output(self, case):
        """Every file the deliverer wrote outside the held copies and the file channel, by relative path."""
        found = {}
        for path in sorted(case.rglob("*")):
            rel = path.relative_to(case)
            if not path.is_file() or rel.parts[0] in TEST_FILES + (CHANNEL_DIR,):
                continue
            if rel.parts[0] == "state" and len(rel.parts) > 1 and rel.parts[1] == "held":
                continue
            found[str(rel)] = path.read_bytes().decode("utf-8", "replace")
        return found

    def assert_confined(self, case, done, transport_kind):
        outputs = self.deliverer_output(case)
        # Every path leaves a trace (a log line or a diagnostic), so the scan below always has something to read.
        self.assertTrue("state/deliver.log" in outputs or done.stderr, done)
        outputs["<stderr>"] = done.stderr.decode("utf-8", "replace")
        if transport_kind != "stdout":
            outputs["<stdout>"] = done.stdout.decode("utf-8", "replace")
        calls_file = case / CALLS_FILE
        calls = calls_file.read_text(encoding="utf-8") if calls_file.exists() else ""
        self.assertIn('"inbox"', calls)
        outputs["<store argv and stdin>"] = calls
        for where, text in outputs.items():
            for word in SENTINELS:
                self.assertNotIn(word, text, "%s holds %r" % (where, word))

    def test_text_reaches_only_the_transport_on_every_path(self):
        for name, modes, transport, body, notices, trace in CASES:
            with self.subTest(case=name):
                case, done = self.run_case(name, modes, transport, body)
                kind = transport(case)["kind"]
                log = case / "state" / "deliver.log"
                traces = (log.read_text(encoding="utf-8") if log.exists() else "") + done.stderr.decode("utf-8")
                self.assertIn(trace, traces)
                self.assert_confined(case, done, kind)
                if kind == "stdout":
                    self.assertIn(TITLE, done.stdout.decode("utf-8", "replace"))
                if notices is not None:
                    channel = sorted((case / CHANNEL_DIR).glob("*")) if (case / CHANNEL_DIR).is_dir() else []
                    self.assertEqual(len(channel), notices, [p.name for p in channel])
                    for notice in channel:
                        self.assertIn(TITLE, notice.read_text(encoding="utf-8"))

    def test_credential_shaped_text_is_delivered_exactly_once(self):
        case, done = self.run_case("twice", (), file_transport, CREDENTIAL_BODY)
        self.assertEqual(done.returncode, 0, done.stderr)
        again = subprocess.run([sys.executable, "-I", str(support.TOOLS_DIR / "deliver.py"), "--config",
                                str(case / "config.json"), "--once"], capture_output=True, timeout=RUN_TIMEOUT_SECS,
                               env={"PATH": "/usr/bin:/bin", "TMPDIR": str(case / "tmp"), "HOME": str(case)},
                               check=False)
        self.assertEqual(again.returncode, 0, again.stderr)
        channel = sorted((case / CHANNEL_DIR).glob("*"))
        self.assertEqual(len(channel), 1)
        self.assertIn("hunter2x", channel[0].read_text(encoding="utf-8"))
        self.assert_confined(case, again, "file")

    def test_the_scan_is_live(self):
        # A deliverer that copied the title into its log would fail the scan.
        case, done = self.run_case("live", (), file_transport, BODY)
        with open(case / "state" / "deliver.log", "a", encoding="utf-8") as log:
            log.write("leak " + TITLE + "\n")
        with self.assertRaises(AssertionError):
            self.assert_confined(case, done, "file")


if __name__ == "__main__":
    unittest.main()
