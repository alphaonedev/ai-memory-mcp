"""The deliverer never writes message text to a log, an error or a diagnostic (#10784 class C).

A log line names a message by id, claimed sender, byte length and a SHA-256 prefix of its text (the title, a newline
and the content, as UTF-8), never by any part of the text. Each test below drives one code path with a sentinel title
and content and then reads every file the deliverer wrote outside the message store (the held copies exist to hand
the text on) and everything written to stderr; no sentinel word may appear.
"""

import hashlib
import io
import unittest

import deliver
from a2alib import transport as tmod

from tests import support
from tests.test_deliver import DelivererCase

TITLE = "zebra quill marmot"
CONTENT = "orchid lantern vellum"
SENTINELS = ("zebra", "quill", "marmot", "orchid", "lantern", "vellum")
SECRET_TAIL = "hunter2x"
STORES = ("held",)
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

    def test_delivered(self):
        d = self.make([self.message_row()])
        self.assertEqual(d.round(), 1)
        self.assertIn(TITLE, self.target.sent[0])  # the transport gets the text; the log does not
        self.assertIn(" delivered %s\n" % META, self.log_text())
        self.assert_no_text()

    def test_credential_shaped_text_is_delivered_and_never_logged(self):
        content = CONTENT + " password=" + SECRET_TAIL
        d = self.make([support.row("m1", title=TITLE, payload=content)])
        self.assertEqual(d.round(), 1)
        self.assertEqual(len(self.target.sent), 1)
        self.assertIn(SECRET_TAIL, self.target.sent[0])
        self.assertIn(" delivered id=m1 from=peer-agent (claimed) bytes=%d sha=%s\n"
                      % (len(TITLE) + 1 + len(content),
                         hashlib.sha256((TITLE + "\n" + content).encode("utf-8")).hexdigest()[:12]),
                      self.log_text())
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


if __name__ == "__main__":
    unittest.main()
