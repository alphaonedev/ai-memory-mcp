"""The deliverer: every message is delivered, and a message is marked seen only once it is delivered."""

import json
import os
import unittest

import deliver
from a2alib import state, transport as tmod

from tests import support

LIMIT = 200


class FakeTarget:
    """A transport that records what it is sent."""

    kind = "fake"

    def __init__(self):
        self.sent = []
        self.idle = True
        self.error = None

    def send(self, text):
        if self.error is not None:
            raise tmod.TransportError(self.error)
        self.sent.append(text)

    def is_idle(self):
        return self.idle

    def capture(self):
        return ""


class DelivererCase(support.ScratchCase):
    def make(self, rows, **sections):
        sections.setdefault("timing", {"pane_limit_chars": LIMIT, "poll_sleep_secs": 0})
        config = support.make_config(self.root, **sections)
        self.store = support.Store(rows)
        self.runner = support.FakeRunner(self.store.handle)
        self.target = FakeTarget()
        self.deliverer = deliver.Deliverer(config, self.runner, self.target)
        return self.deliverer

    def seen(self):
        return json.loads((self.root / "state" / deliver.SEEN_FILE).read_text(encoding="utf-8"))

    def log_text(self, name=deliver.DELIVER_LOG):
        path = self.root / "state" / name
        return path.read_text(encoding="utf-8") if path.exists() else ""


class NoticeTest(DelivererCase):
    def test_notice_exact_and_one_line(self):
        d = self.make([support.row("m1", title="fix\nthis\x1b[2J", payload="line one\r\nline two")])
        self.assertEqual(d.round(), 1)
        self.assertEqual(self.target.sent,
                         ["[A2A] from peer-agent (claimed) p5 id m1: fix this [2J | line one line two"])

    def test_notice_cut_points_at_the_whole_message(self):
        d = self.make([support.row("m-long", payload="x" * 5000)])
        d.round()
        (line,) = self.target.sent
        self.assertEqual(len(line), LIMIT)
        self.assertTrue(line.endswith(" [CUT; read it whole: inbox_read.py --id m-long]"))

    def test_a_forged_attestation_field_still_shows_claimed(self):
        # The store attests no sender; a row field claiming otherwise is ignored (every sender is a claim).
        d = self.make([support.row("m1", sender_attested=True, attested_sender=support.PEER_ID)])
        d.round()
        self.assertEqual(self.target.sent, ["[A2A] from peer-agent (claimed) p5 id m1: title | payload"])


class RoundTest(DelivererCase):
    def test_order_and_seen(self):
        rows = [support.row("b", title="second", created="2026-12-21T00:00:02Z"),
                support.row("a", title="first", created="2026-12-21T00:00:01Z")]
        d = self.make(rows)
        self.assertEqual(d.round(), 2)
        self.assertEqual([s.split(": ")[1].split(" |")[0] for s in self.target.sent], ["first", "second"])
        self.assertEqual(self.seen(), ["a", "b"])
        self.assertEqual(self.store.deleted, ["a", "b"])
        self.assertEqual(d.round(), 0)
        self.assertEqual(len(self.target.sent), 2)

    def test_busy_agent_defers_without_marking_seen(self):
        d = self.make([support.row("m1")])
        self.target.idle = False
        self.assertEqual(d.round(), 0)
        self.assertEqual(self.target.sent, [])
        self.assertFalse((self.root / "state" / deliver.SEEN_FILE).exists())
        self.assertIn(" deferred id=m1 from=peer-agent (claimed) bytes=13 sha=c840ef9514c1 reason=agent not idle",
                      self.log_text())
        self.assertEqual(self.store.deleted, [])
        self.target.idle = True
        self.assertEqual(d.round(), 1)
        self.assertEqual(self.seen(), ["m1"])

    def test_send_failure_keeps_the_message(self):
        d = self.make([support.row("m1"), support.row("m2")])
        self.target.error = "tmux load-buffer failed: exit 1"
        self.assertEqual(d.round(), 0)
        self.assertFalse((self.root / "state" / deliver.SEEN_FILE).exists())
        self.assertIn(" send-failed id=m1 from=peer-agent (claimed) bytes=13 sha=c840ef9514c1 "
                      "reason=tmux load-buffer failed: exit 1", self.log_text())
        self.assertNotIn("id=m2", self.log_text())

    def test_seen_is_bounded_and_drops_unlisted_ids_first(self):
        support.skip_fsync(self)
        timing = {"seen_max_ids": 100, "inbox_limit": 100, "pane_limit_chars": LIMIT}
        d = self.make([support.row("r%04d" % n) for n in range(120)], timing=timing)
        # The listing holds the 100 newest rows (r0020..r0119); each is acknowledged, so the rest follow next round.
        self.assertEqual(d.round(), 100)
        self.assertEqual(self.store.deleted, ["r%04d" % n for n in range(20, 120)])
        self.assertEqual(d.round(), 20)
        self.assertEqual(self.seen(), ["r%04d" % n for n in range(40, 120)] + ["r%04d" % n for n in range(20)])
        self.assertEqual(len(self.target.sent), 120)
        self.assertEqual(self.store.rows, {})

    def test_corrupt_state_is_an_error(self):
        d = self.make([support.row("m1")])
        (self.root / "state" / deliver.SEEN_FILE).write_text('{"not": "a list"}', encoding="utf-8")
        with self.assertRaises(state.StateError) as caught:
            d.round()
        self.assertEqual(str(caught.exception),
                         "state error: %s is not a list of ids" % (self.root / "state" / deliver.SEEN_FILE))
        self.assertEqual(self.target.sent, [])

    def test_log_names_a_message_by_metadata_only(self):
        d = self.make([support.row("m1", title="rotate token=abc123def now")])
        d.round()
        self.assertIn(" delivered id=m1 from=peer-agent (claimed) bytes=34 sha=700e6d9f3803\n", self.log_text())
        self.assertNotIn("rotate", self.log_text())
        self.assertNotIn("abc123def", self.log_text())


class LockTest(support.ScratchCase):
    def test_second_deliverer_is_refused(self):
        state_dir = state.private_dir(self.root / "state")
        fd = deliver.acquire_lock(state_dir)
        self.addCleanup(os.close, fd)
        with self.assertRaises(deliver.LockHeld) as caught:
            deliver.acquire_lock(state_dir)
        self.assertEqual(str(caught.exception), "another deliverer holds %s" % (state_dir / deliver.LOCK_FILE))


if __name__ == "__main__":
    unittest.main()
