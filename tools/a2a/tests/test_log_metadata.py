"""The deliverer never writes message text to a log, an error or a diagnostic (#10784 class C).

A log line names a message by id, claimed sender, byte length and a SHA-256 prefix of its text (the title, a newline
and the content, as UTF-8), never by any part of the text. Each test below drives one code path with a sentinel title
and content and then reads every file the deliverer wrote outside the message stores (the held copies and the queued
digest are stores: they exist to hand the text on) and everything written to stderr; no sentinel word may appear.
"""

import hashlib
import io
import subprocess
import sys
import unittest

import deliver
from a2alib import proc, transport as tmod

from tests import support
from tests.test_deliver import HOOK_COMMAND, DelivererCase

TITLE = "zebra quill marmot"
CONTENT = "orchid lantern vellum"
SENTINELS = ("zebra", "quill", "marmot", "orchid", "lantern", "vellum")
SECRET_TAIL = "hunter2x"
PROBE_TIMEOUT_SECS = 60
STORES = ("held", deliver.DIGEST_FILE)
TEXT_BYTES = len(TITLE) + 1 + len(CONTENT)
TEXT_SHA = hashlib.sha256((TITLE + "\n" + CONTENT).encode("utf-8")).hexdigest()[:12]
META = "id=m1 from=peer-agent (claimed) bytes=%d sha=%s" % (TEXT_BYTES, TEXT_SHA)


class BodyNeverLoggedTest(DelivererCase):
    def written(self):
        """Every file the deliverer wrote outside the message stores, as one text."""
        state_dir = self.root / "state"
        parts = []
        for path in sorted(state_dir.rglob("*")):
            rel = path.relative_to(state_dir)
            if path.is_file() and rel.parts[0] not in STORES:
                parts.append(path.read_bytes().decode("utf-8", "replace"))
        return "\n".join(parts)

    def assert_no_text(self, *extra):
        written = self.written()
        self.assertTrue(written, "the path under test wrote no log")
        for text in (written, *extra):
            for word in SENTINELS + (SECRET_TAIL,):
                self.assertNotIn(word, text)

    def message_row(self, **extra):
        return support.row("m1", title=TITLE, payload=CONTENT, **extra)

    def runner_with_hook(self, hook):
        """Route the triage hook to `hook(argv, input_bytes)` and every ai-memory verb to the store."""

        def run(argv, input_bytes):
            if argv == HOOK_COMMAND:
                return hook(argv, input_bytes)
            return self.store.handle(argv, input_bytes)

        self.runner.handler = run

    def test_delivered_without_triage(self):
        d = self.make([self.message_row()])
        self.assertEqual(d.round(), 1)
        self.assertIn(TITLE, self.target.sent[0])  # the transport gets the text; the log does not
        self.assertIn(" delivered %s reason=no-triage" % META, self.log_text())
        self.assert_no_text()

    def test_delivered_after_triage(self):
        d = self.make([self.message_row()], answers={TITLE: ("action", 0.99)})
        self.assertEqual(d.round(), 1)
        self.assertIn(" delivered %s reason=action" % META, self.log_text())
        self.assert_no_text()

    def test_deferred(self):
        d = self.make([self.message_row()])
        self.target.idle = False
        self.assertEqual(d.round(), 0)
        self.assertIn(" deferred %s reason=agent not idle" % META, self.log_text())
        self.assert_no_text()

    def test_send_failed(self):
        d = self.make([self.message_row()])
        self.target.error = "tmux load-buffer failed: exit 1"
        self.assertEqual(d.round(), 0)
        self.assertIn(" send-failed %s reason=tmux load-buffer failed: exit 1" % META, self.log_text())
        self.assert_no_text()

    def test_transport_error_from_a_real_transport(self):
        # A lone surrogate cannot be encoded: the transport's own error is logged, and it carries no text.
        d = self.make([support.row("m1", title=TITLE, payload=CONTENT + " \ud800")])
        d.target = tmod.FileChannel(directory=self.root / "channel", max_pending=10)
        self.assertEqual(d.round(), 0)
        self.assertIn(" send-failed id=m1 from=peer-agent (claimed) bytes=", self.log_text())
        self.assertIn(" reason=file send failed: text is not valid UTF-8", self.log_text())
        self.assert_no_text()

    def test_noise(self):
        d = self.make([self.message_row()], answers={TITLE: ("noise", 0.95)})
        self.assertEqual(d.round(), 1)
        self.assertIn(" %s noise p=0.95" % META, self.log_text(deliver.NOISE_LOG))
        self.assertIn(" noise %s reason=noise p=0.95" % META, self.log_text())
        self.assert_no_text()

    def test_digest_queued_and_sent(self):
        timing = {"pane_limit_chars": 200, "digest_max_items": 1}
        d = self.make([self.message_row()], answers={TITLE: ("status", 0.95)}, timing=timing)
        self.assertEqual(d.round(), 1)
        self.assertIn(" digest-queued %s reason=status p=0.95" % META, self.log_text())
        self.assertIn(" digest-sent reason=1 items", self.log_text())
        self.assertIn(TITLE, self.target.sent[0])
        self.assert_no_text()

    def test_triage_hook_fails(self):
        d = self.make([self.message_row()], answers={})
        self.runner_with_hook(lambda argv, input_bytes: support.failed(3))
        self.assertEqual(d.round(), 1)
        self.assertIn(" delivered %s reason=no-triage" % META, self.log_text())
        self.assert_no_text()

    def test_triage_hook_times_out(self):
        def timed_out(argv, input_bytes):
            raise proc.RunnerError("runner error: triage-hook timed out after 25 s")

        d = self.make([self.message_row()], answers={})
        self.runner_with_hook(timed_out)
        self.assertEqual(d.round(), 1)
        self.assertIn(" delivered %s reason=no-triage" % META, self.log_text())
        self.assert_no_text()

    def test_withheld(self):
        content = CONTENT + " password=" + SECRET_TAIL
        d = self.make([support.row("m1", title=TITLE, payload=content)], answers={TITLE: ("noise", 0.99)})
        self.assertEqual(d.round(), 1)
        self.assertNotIn(HOOK_COMMAND, [call[0] for call in self.runner.calls])
        self.assertEqual(len(self.target.sent), 1)
        self.assertIn(" delivered id=m1 from=peer-agent (claimed) bytes=%d sha=%s reason=triage: withheld (suspicion)"
                      % (len(TITLE) + 1 + len(content),
                         hashlib.sha256((TITLE + "\n" + content).encode("utf-8")).hexdigest()[:12]),
                      self.log_text())
        self.assert_no_text()

    def test_ack_failed(self):
        d = self.make([self.message_row()])
        self.store.refuse_delete = True
        self.assertEqual(d.round(), 1)
        self.assertIn(" ack-failed %s reason=" % META, self.log_text())
        self.assert_no_text()

    def test_round_failed_and_stop_on_stderr(self):
        d = self.make([self.message_row()])
        self.target.idle = False
        stop = deliver.StopFlag()
        stderr = io.StringIO()

        def one_round():
            stop.set()
            raise tmod.TransportError("tmux capture failed: exit 1")

        d.round = one_round
        deliver.serve(d, stop, stderr)
        deliver.note(d, stderr, "stopped")
        self.assertIn(" round-failed reason=tmux capture failed: exit 1", self.log_text())
        self.assert_no_text(stderr.getvalue())

    def test_a_fake_target_error_naming_the_text_would_be_caught(self):
        # The scan itself is live: a log line that did carry the text fails it.
        d = self.make([self.message_row()])
        d.log("probe", reason=TITLE)
        with self.assertRaises(AssertionError):
            self.assert_no_text()


class TriageImportTest(unittest.TestCase):
    """deliver.py imports the triage module only when a hook is configured, and agrees with it on the actions."""

    def test_actions_match_triage(self):
        from a2alib import triage

        self.assertEqual((deliver.DELIVER, deliver.DIGEST, deliver.NOISE), (triage.DELIVER, triage.DIGEST, triage.NOISE))

    def test_deliver_does_not_import_triage(self):
        probe = "import sys; sys.path.insert(0, sys.argv[1]); import deliver; print('a2alib.triage' in sys.modules)"
        done = subprocess.run([sys.executable, "-I", "-c", probe, str(support.TOOLS_DIR)], capture_output=True,
                              timeout=PROBE_TIMEOUT_SECS, check=False)
        self.assertEqual((done.returncode, done.stdout), (0, b"False\n"), done.stderr)


if __name__ == "__main__":
    unittest.main()
