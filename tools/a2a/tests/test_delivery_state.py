"""Delivery state (#10784 class B): every inbox row is sent at most once, and handled rows never starve new ones.

The real inbox lists priority first, then newest first, at most `--limit` rows, with no offset; a row leaves the
listing only through `delete` (archive-first). The deliverer therefore acknowledges every handled row with `delete`,
keeps every still-listed id in its seen set, and refuses a seen set smaller than one listing.

The expected counts below are written out by hand from the store semantics (support.Store), never computed by the
code under test; the generative case takes its expected total from the generator's own row counter.
"""

import io
import json
import random
import re
import unittest
from unittest import mock

import deliver
import inbox_read
from a2alib import config as cfgmod, state

from tests import support
from tests.test_deliver import FakeTarget

LIMIT = 200
NOTICE_ID_RE = re.compile(r" id (\S+): ")
GENERATIVE_SEED = 10784
GENERATIVE_SCENARIOS = 12
GENERATIVE_ROUNDS = 5
GENERATIVE_MAX_INITIAL = 30
GENERATIVE_MAX_ARRIVALS = 8
GENERATIVE_MAX_LIMIT = 30
GENERATIVE_IDLE_ODDS = 0.7
SEEN_FLOOR = cfgmod.TIMING["seen_max_ids"][1]

# name, initial rows, inbox_limit, seen_max_ids, deletes refused, arrivals before each round, sends per round
SEND_TABLE = (
    ("one listing holds every row", 150, 500, 500, False, (0, 0, 0), (150, 0, 0)),
    ("rows past one listing follow", 150, 100, 100, False, (0, 0, 0), (100, 50, 0)),
    ("a tiny listing drains in turns", 10, 3, 100, False, (0, 0, 0, 0, 0), (3, 3, 3, 1, 0)),
    ("arrivals between rounds", 5, 4, 100, False, (0, 2, 2, 0), (4, 3, 2, 0)),
    ("refused deletes never re-send", 150, 100, 100, True, (0, 0, 0), (100, 0, 0)),
    ("refused deletes: a newer row still comes in", 150, 100, 100, True, (0, 1, 0), (100, 1, 0)),
)


def sent_ids(sent):
    return [NOTICE_ID_RE.search(line).group(1) for line in sent]


class Harness(support.ScratchCase):
    def setUp(self):
        super().setUp()
        support.skip_fsync(self)

    def make(self, rows, inbox_limit, seen_max_ids, **sections):
        sections.setdefault("timing", {"pane_limit_chars": LIMIT, "poll_sleep_secs": 0, "inbox_limit": inbox_limit,
                                       "seen_max_ids": seen_max_ids})
        config = support.make_config(self.root, **sections)
        self.store = support.Store(rows)
        self.runner = support.FakeRunner(self.store.handle)
        self.target = FakeTarget()
        self.deliverer = deliver.Deliverer(config, self.runner, self.target)
        return self.deliverer

    def rounds(self, arrivals, start):
        """Run one round per entry of `arrivals` (rows added before it); the number of notices sent per round."""
        counts, serial = [], start
        for count in arrivals:
            for _ in range(count):
                self.store.add(support.row("n%04d" % serial))
                serial += 1
            before = len(self.target.sent)
            self.deliverer.round()
            counts.append(len(self.target.sent) - before)
        return counts

    def log_text(self):
        path = self.root / "state" / deliver.DELIVER_LOG
        return path.read_text(encoding="utf-8") if path.exists() else ""


class SeenFloorTest(support.ScratchCase):
    """A seen set smaller than one listing forgets ids the inbox still lists, so it is refused at load."""

    CASES = (
        (500, 100, "config error: timing.seen_max_ids (100) must be at least timing.inbox_limit (500)"),
        (500, 499, "config error: timing.seen_max_ids (499) must be at least timing.inbox_limit (500)"),
        (101, 100, "config error: timing.seen_max_ids (100) must be at least timing.inbox_limit (101)"),
        (500, 500, None),
        (100, 100, None),
        (1, 100, None),
    )

    def test_seen_max_ids_below_inbox_limit_is_refused(self):
        for inbox_limit, seen_max_ids, expected in self.CASES:
            with self.subTest(inbox_limit=inbox_limit, seen_max_ids=seen_max_ids):
                timing = {"inbox_limit": inbox_limit, "seen_max_ids": seen_max_ids}
                if expected is None:
                    config = support.make_config(self.root, timing=timing)
                    self.assertEqual((config.timing["inbox_limit"], config.timing["seen_max_ids"]),
                                     (inbox_limit, seen_max_ids))
                    continue
                with self.assertRaises(cfgmod.ConfigError) as caught:
                    support.make_config(self.root, timing=timing)
                self.assertEqual(str(caught.exception), expected)

    def test_defaults_pass_the_floor(self):
        config = support.make_config(self.root)
        self.assertGreaterEqual(config.timing["seen_max_ids"], config.timing["inbox_limit"])


class SendCountTest(Harness):
    def test_send_table(self):
        for name, initial, inbox_limit, seen_max_ids, refused, arrivals, expected in SEND_TABLE:
            with self.subTest(case=name):
                self.root = support.scratch(self)
                self.make([support.row("r%04d" % n) for n in range(initial)], inbox_limit, seen_max_ids)
                self.store.refuse_delete = refused
                self.assertEqual(tuple(self.rounds(arrivals, initial)), expected)
                ids = sent_ids(self.target.sent)
                self.assertEqual(len(ids), len(set(ids)), "a row was sent twice")
                self.assertEqual(sum(expected), len(ids))

    def test_reviewer_case_cannot_be_configured_and_its_nearest_legal_form_sends_each_row_once(self):
        # seen_max_ids=100 with inbox_limit=500 re-sent 150 rows as 150/50/50 (250 sends); it is now refused at load.
        with self.assertRaises(cfgmod.ConfigError):
            support.make_config(self.root, timing={"inbox_limit": 500, "seen_max_ids": 100})
        self.make([support.row("r%04d" % n) for n in range(150)], 500, 500)
        self.assertEqual(self.rounds((0, 0, 0), 150), [150, 0, 0])
        self.assertEqual(self.store.rows, {})
        self.assertEqual(self.store.deleted, ["r%04d" % n for n in range(150)])

    def test_a_listed_high_priority_row_is_never_forgotten_while_deletes_fail(self):
        # The high-priority row stays listed (its delete is refused) while newer rows rotate through the seen set;
        # dropping the oldest seen id blindly would forget it and send it again.
        rows = [support.row("h-first", priority=9)] + [support.row("r%04d" % n) for n in range(99)]
        self.make(rows, 100, 100)
        self.store.refuse_delete = True
        self.assertEqual(self.rounds((0,), 99), [100])
        self.assertEqual(self.rounds((1,) * 100, 99), [1] * 100)
        ids = sent_ids(self.target.sent)
        self.assertEqual(ids.count("h-first"), 1)
        self.assertEqual(len(ids), 200)
        self.assertEqual(len(ids), len(set(ids)))
        self.assertIn(" ack-failed id=h-first from=peer-agent (claimed) bytes=13 sha=c840ef9514c1 "
                      "reason=delete failed: exit %d" % support.Store.REFUSED_EXIT, self.log_text())

    def test_a_failed_delete_is_retried_without_a_second_send(self):
        self.make([support.row("m1")], 500, 500)
        self.store.refuse_delete = True
        self.assertEqual(self.rounds((0,), 1), [1])
        self.assertEqual(self.store.deleted, [])
        self.store.refuse_delete = False
        self.assertEqual(self.rounds((0, 0), 1), [0, 0])
        self.assertEqual(self.store.deleted, ["m1"])

    def test_a_deferred_row_is_neither_seen_nor_deleted(self):
        self.make([support.row("m1")], 500, 500)
        self.target.idle = False
        self.assertEqual(self.rounds((0,), 1), [0])
        self.assertEqual((self.store.deleted, list(self.store.rows)), ([], ["m1"]))

    def test_generative_rows_are_each_sent_exactly_once(self):
        rng = random.Random(GENERATIVE_SEED)
        for scenario in range(GENERATIVE_SCENARIOS):
            with self.subTest(scenario=scenario):
                self.root = support.scratch(self)
                inbox_limit = rng.randint(1, GENERATIVE_MAX_LIMIT)
                seen_max_ids = rng.randint(max(SEEN_FLOOR, inbox_limit), SEEN_FLOOR * 3)
                created = 0
                rows = []
                for _ in range(rng.randint(0, GENERATIVE_MAX_INITIAL)):
                    rows.append(support.row("g%04d" % created, priority=rng.randint(1, 10)))
                    created += 1
                self.make(rows, inbox_limit, seen_max_ids)
                for _ in range(GENERATIVE_ROUNDS):
                    for _ in range(rng.randint(0, GENERATIVE_MAX_ARRIVALS)):
                        self.store.add(support.row("g%04d" % created, priority=rng.randint(1, 10)))
                        created += 1
                    self.target.idle = rng.random() < GENERATIVE_IDLE_ODDS
                    self.deliverer.round()
                self.target.idle = True
                for _ in range(created // inbox_limit + 2):
                    self.deliverer.round()
                ids = sent_ids(self.target.sent)
                self.assertEqual(sorted(ids), ["g%04d" % n for n in range(created)])
                self.assertEqual(self.store.rows, {})


class HeldCopyTest(Harness):
    """A cut notice points at inbox_read.py --id; the row is deleted once handled, so a held copy answers it."""

    def read(self, row_id):
        config_path = support.write_config(self.root, support.document(self.root))
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(inbox_read.cli, "runner_for", return_value=self.runner):
            code = inbox_read.main(["--config", str(config_path), "--id", row_id], stdout=out, stderr=err)
        return code, out.getvalue(), err.getvalue()

    def test_the_cut_pointer_still_reads_the_whole_message_after_the_delete(self):
        self.make([support.row("m-long", payload="x" * 5000)], 500, 500)
        self.deliverer.round()
        self.assertEqual(self.store.rows, {})
        code, out, err = self.read("m-long")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, "id: m-long\nfrom: peer-agent (claimed)\npriority: 5\ncreated_at: 2026-12-21T00:00:00Z\n"
                              "title: title\n\n%s\n" % ("x" * 5000))

    def test_no_delete_without_a_held_copy(self):
        self.make([support.row("m1")], 500, 500)
        (self.root / "state" / "held").write_text("not a directory", encoding="utf-8")
        with self.assertRaises(state.StateError) as caught:
            self.deliverer.round()
        self.assertEqual(str(caught.exception), "state error: cannot hold copies in %s: FileExistsError"
                         % (self.root / "state" / "held"))
        self.assertEqual(self.store.deleted, [])
        self.assertEqual(sent_ids(self.target.sent), ["m1"])
        (self.root / "state" / "held").unlink()
        self.deliverer.round()
        self.assertEqual(self.store.deleted, ["m1"])
        self.assertEqual(sent_ids(self.target.sent), ["m1"])
        self.assertEqual(json.loads((self.root / "state" / deliver.SEEN_FILE).read_text(encoding="utf-8")), ["m1"])

    def test_unknown_id_names_both_places(self):
        self.make([], 500, 500)
        self.assertEqual(self.read("nope"), (inbox_read.EXIT_NOT_FOUND, "",
                                             "error: no message with id nope in the inbox or among held messages\n"))


if __name__ == "__main__":
    unittest.main()
