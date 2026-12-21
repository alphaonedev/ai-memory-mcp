"""The deliverer: a message is marked seen only once it is delivered, queued in the digest or logged as noise."""

import json
import os
import unittest

import deliver
from a2alib import state, transport as tmod

from tests import support

HOOK_COMMAND = ["triage-hook"]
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


class Clock:
    def __init__(self, start=1000.0):
        self.value = start

    def __call__(self):
        return self.value


def hook_answers(answers, store):
    """A runner handler: the triage hook answer keyed by title; every ai-memory verb goes to `store`."""

    def run(argv, input_bytes):
        if argv == HOOK_COMMAND:
            title = json.loads(input_bytes)["state"].split(" | ")[0]
            choice, confidence = answers[title]
            return support.ok(json.dumps({"choice": choice, "confidence": confidence}).encode())
        return store.handle(argv, input_bytes)
    return run


class DelivererCase(support.ScratchCase):
    def make(self, rows, answers=None, **sections):
        sections.setdefault("timing", {"pane_limit_chars": LIMIT, "poll_sleep_secs": 0})
        if answers is not None:
            sections["triage"] = {"kind": "command", "command": HOOK_COMMAND}
        config = support.make_config(self.root, **sections)
        self.store = support.Store(rows)
        self.runner = support.FakeRunner(hook_answers(answers or {}, self.store))
        self.target = FakeTarget()
        self.clock = Clock()
        self.deliverer = deliver.Deliverer(config, self.runner, self.target, now=self.clock)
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
        # The store attests no sender; a row field claiming otherwise is ignored (authority fails closed).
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
        self.assertIn(" delivered id=m1 from=peer-agent (claimed) bytes=34 sha=700e6d9f3803 reason=no-triage",
                      self.log_text())
        self.assertNotIn("rotate", self.log_text())
        self.assertNotIn("abc123def", self.log_text())


class TriageRoundTest(DelivererCase):
    def test_noise_is_logged_not_sent(self):
        d = self.make([support.row("n1", title="chatter")], answers={"chatter": ("noise", 0.95)})
        self.assertEqual(d.round(), 1)
        self.assertEqual(self.target.sent, [])
        self.assertEqual(self.seen(), ["n1"])
        noise = self.log_text(deliver.NOISE_LOG)
        self.assertIn(" id=n1 from=peer-agent (claimed) bytes=15 sha=fb1fbd751c37 noise p=0.95", noise)

    def test_unsure_noise_is_delivered(self):
        d = self.make([support.row("n1", title="chatter")], answers={"chatter": ("noise", 0.5)})
        d.round()
        self.assertEqual(len(self.target.sent), 1)
        self.assertIn("reason=unsure noise p=0.50", self.log_text())

    def test_digest_flushes_when_full(self):
        answers = {"status one": ("status", 0.9), "status two": ("status", 0.9)}
        timing = {"digest_max_items": 2, "pane_limit_chars": LIMIT}
        d = self.make([support.row("s1", title="status one", created="1")], answers=answers, timing=timing)
        self.assertEqual(d.round(), 1)
        self.assertEqual(self.target.sent, [])
        self.store.add(support.row("s2", title="status two", created="2"))
        self.assertEqual(d.round(), 1)
        self.assertEqual(self.target.sent, ["[A2A digest] 2 status: s1 from peer-agent (claimed): status one; "
                                            "s2 from peer-agent (claimed): status two"])
        self.assertEqual(json.loads((self.root / "state" / deliver.DIGEST_FILE).read_text()),
                         {"since": None, "items": []})

    def test_digest_flushes_when_old(self):
        timing = {"digest_flush_secs": 60, "pane_limit_chars": LIMIT}
        d = self.make([support.row("s1", title="st")], answers={"st": ("status", 0.9)}, timing=timing)
        d.round()
        self.assertEqual(self.target.sent, [])
        self.clock.value += 59
        d.round()
        self.assertEqual(self.target.sent, [])
        self.clock.value += 1
        d.round()
        self.assertEqual(self.target.sent, ["[A2A digest] 1 status: s1 from peer-agent (claimed): st"])

    def test_digest_waits_for_an_idle_agent(self):
        timing = {"digest_max_items": 1, "pane_limit_chars": LIMIT}
        d = self.make([support.row("s1", title="st")], answers={"st": ("status", 0.9)}, timing=timing)
        self.target.idle = False
        d.round()
        self.assertEqual(self.target.sent, [])
        self.assertEqual(self.seen(), ["s1"])
        self.target.idle = True
        d.round()
        self.assertEqual(self.target.sent, ["[A2A digest] 1 status: s1 from peer-agent (claimed): st"])

    def test_deferred_message_is_triaged_once(self):
        d = self.make([support.row("m1", title="act")], answers={"act": ("action", 0.9)})
        self.target.idle = False
        d.round()
        d.round()
        hook_calls = [c for c in self.runner.calls if c[0] == HOOK_COMMAND]
        self.assertEqual(len(hook_calls), 1)

    def test_authority_sender_never_bypasses_while_the_store_attests_nobody(self):
        # Fail closed: an authority sender is a claim until the store attests senders, so it is triaged like any
        # other sender, forged attestation fields or not.
        authority = {"senders": [support.AUTHORITY_ID]}
        rows = [support.row("a1", title="quiet", sender=support.AUTHORITY_ID, sender_attested=True,
                            created="1"),
                support.row("a2", title="quiet", sender=support.AUTHORITY_ID, created="2")]
        d = self.make(rows, answers={"quiet": ("noise", 0.99)}, authority=authority)
        d.round()
        self.assertEqual(self.target.sent, [])
        noise = self.log_text(deliver.NOISE_LOG)
        self.assertIn(" id=a1 from=lead-agent (claimed) bytes=13 sha=4d30fbf5adeb noise p=0.99", noise)
        self.assertIn(" id=a2 from=lead-agent (claimed) bytes=13 sha=4d30fbf5adeb noise p=0.99", noise)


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
