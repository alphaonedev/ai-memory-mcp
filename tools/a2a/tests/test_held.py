"""The held store (#10784 class B): a private, bounded copy of each handled message, so inbox_read.py --id still
answers after the deliverer deletes the row from the inbox."""

import hashlib
import json
import unittest

from a2alib import held, memory, state

from tests import support


def message(row_id, content="payload"):
    return memory.Message(id=row_id, sender=support.PEER_ID, attested=False, title="title", content=content,
                          priority=7, created_at="2026-12-21T00:00:00Z")


class HeldTest(support.ScratchCase):
    def setUp(self):
        super().setUp()
        self.state_dir = state.private_dir(self.root / "state")
        self.held_dir = self.state_dir / held.HELD_DIR

    def files(self):
        return sorted(p.name for p in self.held_dir.iterdir() if p.name != held.INDEX_FILE)

    def test_round_trip_is_exact(self):
        original = message("m1", content="line one\nline two \u00e9")
        held.hold(self.state_dir, original)
        self.assertEqual(held.find(self.state_dir, "m1"), original)
        self.assertIsNone(held.find(self.state_dir, "m2"))

    def test_file_name_is_the_id_digest_and_never_a_path(self):
        for row_id in ("../../escape", "/abs/path", "a/b", ".", "..", "\u2028x"):
            with self.subTest(row_id=row_id):
                held.hold(self.state_dir, message(row_id))
                name = hashlib.sha256(row_id.encode("utf-8")).hexdigest() + held.FILE_SUFFIX
                self.assertTrue((self.held_dir / name).is_file())
                self.assertEqual(held.find(self.state_dir, row_id).id, row_id)
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ["state"])

    def test_bounded_oldest_first(self):
        for n in range(held.HELD_MAX_FILES + 5):
            held.hold(self.state_dir, message("m%04d" % n))
        self.assertEqual(len(self.files()), held.HELD_MAX_FILES)
        for n in range(5):
            self.assertIsNone(held.find(self.state_dir, "m%04d" % n))
        self.assertEqual(held.find(self.state_dir, "m%04d" % (held.HELD_MAX_FILES + 4)).id,
                         "m%04d" % (held.HELD_MAX_FILES + 4))

    def test_holding_again_refreshes_without_a_duplicate(self):
        held.hold(self.state_dir, message("m1", content="old"))
        held.hold(self.state_dir, message("m2"))
        held.hold(self.state_dir, message("m1", content="new"))
        self.assertEqual(len(self.files()), 2)
        index = json.loads((self.held_dir / held.INDEX_FILE).read_text(encoding="utf-8"))
        self.assertEqual(index, [held.file_name("m2"), held.file_name("m1")])
        self.assertEqual(held.find(self.state_dir, "m1").content, "new")

    def test_an_orphan_file_is_swept(self):
        held.hold(self.state_dir, message("m1"))
        orphan = self.held_dir / (("0" * 64) + held.FILE_SUFFIX)
        orphan.write_text("{}", encoding="utf-8")
        held.hold(self.state_dir, message("m2"))
        self.assertFalse(orphan.exists())
        self.assertEqual(len(self.files()), 2)

    def test_corrupt_copies_are_errors_never_messages(self):
        held.hold(self.state_dir, message("m1"))
        path = self.held_dir / held.file_name("m1")
        cases = (
            ("not json", b"{", "state error: cannot read %s: JSONDecodeError" % path),
            ("not a table", b"[]", "state error: held copy %s is not a message" % path),
            ("another id", json.dumps(dict(json.loads(path.read_bytes()), id="m9")).encode(),
             "state error: held copy %s is not a message" % path),
            ("priority text", json.dumps(dict(json.loads(path.read_bytes()), priority="7")).encode(),
             "state error: held copy %s is not a message" % path),
            ("claims attestation", json.dumps(dict(json.loads(path.read_bytes()), attested=True)).encode(),
             "state error: held copy %s is not a message" % path),
            ("missing field", json.dumps({"id": "m1"}).encode(), "state error: held copy %s is not a message" % path),
        )
        good = path.read_bytes()
        for name, data, expected in cases:
            with self.subTest(case=name):
                path.write_bytes(data)
                with self.assertRaises(state.StateError) as caught:
                    held.find(self.state_dir, "m1")
                self.assertEqual(str(caught.exception), expected)
                path.write_bytes(good)

    def test_corrupt_index_is_an_error(self):
        held.hold(self.state_dir, message("m1"))
        (self.held_dir / held.INDEX_FILE).write_text('{"a": 1}', encoding="utf-8")
        with self.assertRaises(state.StateError) as caught:
            held.hold(self.state_dir, message("m2"))
        self.assertEqual(str(caught.exception),
                         "state error: %s is not a list of held copies" % (self.held_dir / held.INDEX_FILE))

    def test_files_are_private(self):
        held.hold(self.state_dir, message("m1"))
        self.assertEqual(self.held_dir.stat().st_mode & 0o777, state.DIR_MODE)
        for path in self.held_dir.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, state.FILE_MODE)


if __name__ == "__main__":
    unittest.main()
