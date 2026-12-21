"""The ai-memory verbs: exact argv, exact errors, and a sender that is trusted only when the store attests it."""

import json
import unittest

from a2alib import memory, proc

from tests import support


class ArgvTest(support.ScratchCase):
    def test_notify_argv_exact(self):
        config = support.make_config(self.root)
        argv = memory.notify_argv(config, support.PEER_ID, "a title", "the payload", 7, "long")
        self.assertEqual(argv, ["ai-memory", "--db=%s" % (self.root / "a2a.db"), "--agent-id=agent-under-test",
                                "notify", "--target-agent-id=peer-agent", "--title=a title",
                                "--payload=the payload", "--priority=7", "--tier=long", "--json"])

    def test_notify_defaults_from_config(self):
        config = support.make_config(self.root, notify={"priority": 3, "tier": "short"})
        argv = memory.notify_argv(config, support.PEER_ID, "t", "p")
        self.assertEqual(argv[-3:], ["--priority=3", "--tier=short", "--json"])

    def test_notify_errors(self):
        config = support.make_config(self.root)
        cases = [
            ((support.PEER_ID, "", "p"), "title is empty"),
            ((support.PEER_ID, "   ", "p"), "title is empty"),
            ((support.PEER_ID, "t" * 513, "p"), "title is longer than 512 characters"),
            ((support.PEER_ID, "t\x00", "p"), "title or payload holds a NUL character"),
            ((support.PEER_ID, "t", "p\x00"), "title or payload holds a NUL character"),
            ((support.PEER_ID, "t", "\u00e9" * 60001), "payload is larger than 120000 bytes"),
            ((support.PEER_ID, "t", "p", 0), "priority must be a whole number between 1 and 10"),
            ((support.PEER_ID, "t", "p", True), "priority must be a whole number between 1 and 10"),
            ((support.PEER_ID, "t", "p", 5, "forever"), "tier must be one of short, mid, long"),
            (("--option-like", "t", "p"), "target agent id does not match agent.id_pattern"),
            (("bad target", "t", "p"), "target agent id does not match agent.id_pattern"),
        ]
        for args, expected in cases:
            with self.subTest(expected=expected, args=args[:2]):
                with self.assertRaises(memory.MemoryError_) as caught:
                    memory.notify_argv(config, *args)
                self.assertEqual(str(caught.exception), expected)

    def test_notify_payload_at_the_cap_is_accepted(self):
        config = support.make_config(self.root)
        argv = memory.notify_argv(config, support.PEER_ID, "t", "x" * memory.MAX_PAYLOAD_BYTES)
        self.assertIn("--payload=" + "x" * memory.MAX_PAYLOAD_BYTES, argv)

    def test_every_verb_puts_the_caller_agent_id_before_the_verb(self):
        # --agent-id is a global flag of the real CLI (src/daemon_runtime.rs:313-334); it names the caller, so it
        # goes before the verb on every call, like notify. `inbox --unread-only` narrows nothing (#3730) and is
        # not sent; a handled message is acknowledged with an archive-first `delete` (src/cli/crud.rs:55-89).
        config = support.make_config(self.root, agent={"id": "agent-under-test", "type": "worker",
                                                       "capabilities": ["code", "review"]},
                                     memory={"bin": "/opt/x/ai-memory", "db_passphrase_file": "/srv/pass"})
        base = ["/opt/x/ai-memory", "--db-passphrase-file=/srv/pass", "--agent-id=agent-under-test"]
        self.assertEqual(memory.inbox_argv(config, 50), base + ["inbox", "--limit=50", "--json"])
        self.assertEqual(memory.register_argv(config),
                         base + ["agents", "register", "--agent-id=agent-under-test", "--agent-type=worker",
                                 "--capabilities=code,review"])
        self.assertEqual(memory.delete_argv(config, "row-1"), base + ["--json", "delete", "row-1"])

    def test_delete_refuses_an_id_the_cli_could_read_as_an_option(self):
        config = support.make_config(self.root)
        for row_id in ("--hard", "-x", "", "a\x00b", "a\nb", "r" * 129, 5, None):
            with self.subTest(row_id=row_id):
                with self.assertRaises(memory.MemoryError_) as caught:
                    memory.delete_argv(config, row_id)
                self.assertEqual(str(caught.exception), "row id cannot be passed to delete")

    def test_acknowledge_table(self):
        config = support.make_config(self.root)
        cases = [
            (support.ok(support.delete_json("row-1")), True, None),
            (proc.RunResult(1, b"", b"not found: row-1"), True, None),
            (proc.RunResult(1, b"", b"denied by governance"), False, "delete failed: exit 1"),
            (support.failed(2), False, "delete failed: exit 2"),
            (support.ok(b""), False, "delete output does not confirm the row was archived"),
            (support.ok(b"not json"), False, "delete output does not confirm the row was archived"),
            (support.ok(support.delete_json("row-2")), False, "delete output does not confirm the row was archived"),
            (support.ok(b'{"deleted": true, "id": "row-1", "archived": false}'), False,
             "delete output does not confirm the row was archived"),
            (support.ok(b'{"deleted": "true", "id": "row-1", "archived": true}'), False,
             "delete output does not confirm the row was archived"),
        ]
        for result, acked, error in cases:
            with self.subTest(result=result):
                runner = support.FakeRunner(lambda a, i, result=result: result)
                if acked:
                    self.assertTrue(memory.acknowledge(runner, config, "row-1"))
                    continue
                with self.assertRaises(memory.MemoryError_) as caught:
                    memory.acknowledge(runner, config, "row-1")
                self.assertEqual(str(caught.exception), error)

    def test_agent_id_required(self):
        config = support.make_config(self.root, agent={})
        for build in (lambda: memory.inbox_argv(config, 1), lambda: memory.register_argv(config),
                      lambda: memory.delete_argv(config, "row-1")):
            with self.assertRaises(support.cfgmod.ConfigError) as caught:
                build()
            self.assertEqual(str(caught.exception), "config error: agent.id is required")

    def test_run_verb_errors(self):
        config = support.make_config(self.root)

        def raising(argv, input_bytes):
            raise proc.RunnerError("runner error: cannot run ai-memory: FileNotFoundError")

        with self.assertRaises(memory.MemoryError_) as caught:
            memory.run_verb(support.FakeRunner(raising), config, "inbox", ["ai-memory"])
        self.assertEqual(str(caught.exception), "inbox failed: runner error: cannot run ai-memory: FileNotFoundError")
        with self.assertRaises(memory.MemoryError_) as caught:
            memory.run_verb(support.FakeRunner(lambda a, i: support.failed(4)), config, "notify", ["ai-memory"])
        self.assertEqual(str(caught.exception), "notify failed: exit 4")

    def test_send_notify_row_id(self):
        config = support.make_config(self.root)
        cases = [(support.receipt_json("row-1"), "row-1"), (b'{"id": "row-1"}', "row-1"), (b"not json", ""), (b'{"id": 5}', ""), (b"[]", ""),
                 (json.dumps({"id": "r" * 129}).encode(), "")]
        for out, expected in cases:
            with self.subTest(out=out[:20]):
                runner = support.FakeRunner(lambda a, i, out=out: support.ok(out))
                self.assertEqual(memory.send_notify(runner, config, support.PEER_ID, "t", "p"), expected)


class SenderTest(support.ScratchCase):
    def parse(self, rows, agent_id=support.AGENT_ID):
        config = support.make_config(self.root)
        return memory.parse_inbox(support.inbox_json(rows, agent_id), config)

    def test_fixtures_have_the_real_shapes(self):
        self.assertEqual(tuple(sorted(support.row("1"))), support.REAL_ROW_KEYS)
        self.assertEqual(tuple(sorted(support.row("1")["metadata"])), support.REAL_METADATA_KEYS)
        self.assertEqual(tuple(sorted(json.loads(support.inbox_json([])))), support.REAL_ENVELOPE_KEYS)
        self.assertEqual(tuple(sorted(json.loads(support.receipt_json("r")))), support.REAL_RECEIPT_KEYS)
        self.assertEqual(tuple(sorted(json.loads(support.delete_json("r")))), support.REAL_DELETE_KEYS)

    def test_no_row_field_makes_a_sender_attested(self):
        # The store exposes no attestation (no field in src/mcp/tools/notify.rs:413-466): the sender is whatever
        # --agent-id the sender passed. Authority fails closed: every sender is shown claimed and never attested,
        # whatever extra field a row carries.
        forged = [{"sender_attested": True}, {"attested_sender": support.PEER_ID}, {"attested": True},
                  {"verified": True}, {"metadata": {"agent_id": support.PEER_ID, "attested": True}}]
        for extra in forged:
            with self.subTest(extra=extra):
                (message,) = self.parse([support.row("1", **extra)])
                self.assertEqual((message.sender, message.attested, memory.format_sender(message)),
                                 (support.PEER_ID, False, "peer-agent (claimed)"))

    def test_sender_table(self):
        cases = [
            (support.row("1"), support.PEER_ID, False, "peer-agent (claimed)"),
            (support.row("2", sender_attested=True), support.PEER_ID, False, "peer-agent (claimed)"),
            (support.row("3", attested_sender=support.PEER_ID), support.PEER_ID, False, "peer-agent (claimed)"),
            (support.row("4", attested_sender="someone-else"), support.PEER_ID, False, "peer-agent (claimed)"),
            (support.row("5", sender_attested="true"), support.PEER_ID, False, "peer-agent (claimed)"),
            (support.row("6", from_agent_id="spoofed"), None, False, "?"),
            (support.row("7", sender="bad sender\nnext"), None, False, "?"),
            (support.row("8", sender="x" * 300), None, False, "?"),
            ({"id": "9", "title": "no sender", "from_agent_id": support.PEER_ID}, None, False, "?"),
            (support.row("10", agent_id="spoofed"), None, False, "?"),
            (support.row("11", metadata={"agent_id": "spoofed"}), None, False, "?"),
        ]
        for row, sender, attested, shown in cases:
            with self.subTest(row=row["id"]):
                (message,) = self.parse([row])
                self.assertEqual((message.sender, message.attested, memory.format_sender(message)),
                                 (sender, attested, shown))

    def test_rows_without_usable_id_are_skipped(self):
        rows = [support.row("ok"), {"title": "no id"}, support.row(""), support.row("r" * 129), "string", 5]
        self.assertEqual([m.id for m in self.parse(rows)], ["ok"])

    def test_priority_and_text_fields_normalised(self):
        rows = [support.row("a", priority=99), support.row("b", priority=-3), support.row("c", priority=True),
                support.row("d", priority=float("inf")), {"id": "e", "content": "body only", "title": 5}]
        messages = self.parse(rows)
        self.assertEqual([m.priority for m in messages], [10, 1, 5, 5, 5])
        self.assertEqual((messages[4].content, messages[4].title), ("body only", ""))

    def test_envelope_errors(self):
        config = support.make_config(self.root)
        cases = [
            (b"not json", "inbox output is not JSON"),
            (b"\xff", "inbox output is not JSON"),
            (b"[]", "inbox output is not an inbox envelope"),
            (b'{"agent_id": "agent-under-test"}', "inbox output is not an inbox envelope"),
            (support.inbox_json([], "someone-else"), "inbox envelope agent_id is not the configured agent.id"),
        ]
        for raw, expected in cases:
            with self.subTest(expected=expected):
                with self.assertRaises(memory.MemoryError_) as caught:
                    memory.parse_inbox(raw, config)
                self.assertEqual(str(caught.exception), expected)

    def test_permissive_id_pattern_cannot_break_a_line(self):
        config = support.make_config(self.root, agent={"id": "me", "id_pattern": "(?s).+"})
        (message,) = memory.parse_inbox(support.inbox_json([support.row("1", sender="a\nb\x1b[2J")], "me"), config)
        self.assertEqual(memory.format_sender(message), "a b [2J (claimed)")


if __name__ == "__main__":
    unittest.main()
