"""Triage is advice that fails safe: every failure, malformed answer or unsure answer delivers."""

import json
import unittest
from unittest import mock

from a2alib import memory, proc, triage

from tests import support

JEV_COMMAND = ["jev-classify"]
HOOK_COMMAND = ["triage-hook", "--strict"]


def jev_answer(choice, probability):
    return json.dumps({"cls": {"choice": choice, "probabilities": {choice: probability}}}).encode("utf-8")


def message(sender=support.PEER_ID, attested=True, title="status update", priority=5):
    return memory.Message(id="m1", sender=sender, attested=attested, title=title, content="body",
                          priority=priority, created_at="2026-12-21T00:00:00Z")


class ParseTest(unittest.TestCase):
    def test_jev_output(self):
        cases = [
            (jev_answer("status", 0.9), triage.Verdict("status", 0.9)),
            (jev_answer("action", 1), triage.Verdict("action", 1.0)),
            (jev_answer("maybe", 0.9), None),
            (jev_answer("status", 1.5), None),
            (jev_answer("status", -0.1), None),
            (json.dumps({"cls": {"choice": "status", "probabilities": {"status": True}}}).encode(), None),
            (json.dumps({"cls": {"choice": "status", "probabilities": {"noise": 0.9}}}).encode(), None),
            (json.dumps({"cls": {"choice": "status", "probabilities": [0.9]}}).encode(), None),
            (b'{"cls": {"choice": "status", "probabilities": {"status": NaN}}}', None),
            (b'{"cls": {"choice": "status", "probabilities": {"status": Infinity}}}', None),
            (json.dumps({"other": {}}).encode(), None),
            (b"[1, 2]", None),
            (b"not json", None),
            (b"\xff\xfe", None),
            (b"", None),
            ("str-not-bytes", None),
            (b"[" * 100000 + b"]" * 100000, None),
            (b" " * (triage.MAX_ANSWER_BYTES + 1), None),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw[:60]):
                self.assertEqual(triage.parse_jev_output(raw), expected)

    def test_command_output(self):
        cases = [
            (b'{"choice": "noise", "confidence": 0.95}', triage.Verdict("noise", 0.95)),
            (b'{"choice": "noise", "confidence": "0.95"}', None),
            (b'{"choice": "noise"}', None),
            (b'{"choice": "NOISE", "confidence": 0.9}', None),
            (b'{"choice": "noise", "confidence": false}', None),
            (b"null", None),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(triage.parse_command_output(raw), expected)

    def test_state_is_bounded_and_one_line(self):
        text = triage.triage_state("t\nitle", "build green " + "x " * 5000)
        self.assertNotIn("\n", text)
        self.assertEqual(len(text), triage.TRIAGE_STATE_CHARS)
        self.assertTrue(text.startswith("t itle | build green x"))

    def test_a_detector_failure_withholds(self):
        with mock.patch.object(triage.suspicion, "reason", side_effect=RuntimeError("detector failed")):
            self.assertTrue(triage.suspicious("build green", "all checks ran"))
        self.assertFalse(triage.suspicious("build green", "all checks ran"))


class HookTest(support.ScratchCase):
    def make(self, kind, handler):
        sections = {"triage": {"kind": kind, "command": JEV_COMMAND if kind == "jev" else HOOK_COMMAND}}
        config = support.make_config(self.root, **sections)
        runner = support.FakeRunner(handler)
        return triage.Triage(config, runner), runner, config

    def test_jev_argv_and_temp_files(self):
        seen = {}

        def handler(argv, input_bytes):
            state_path, question_path = argv[argv.index("--state-file") + 1], argv[argv.index("--questions") + 1]
            with open(state_path, encoding="utf-8") as handle:
                seen["state"] = handle.read()
            with open(question_path, encoding="utf-8") as handle:
                seen["question"] = json.load(handle)
            seen["paths"] = (state_path, question_path)
            return support.ok(jev_answer("status", 0.92))

        hook, runner, config = self.make("jev", handler)
        self.assertEqual(hook.classify("title", "body"), triage.Verdict("status", 0.92))
        argv = runner.calls[0][0]
        self.assertEqual(argv[0], "jev-classify")
        self.assertEqual(argv[-2:], ["--format", "json"])
        self.assertIsNone(runner.calls[0][1])
        self.assertEqual(seen["state"], "title | body")
        self.assertEqual(seen["question"], triage.question())
        for path in seen["paths"]:
            self.assertTrue(path.startswith(str(config.tmp_dir) + "/"))
            self.assertFalse(support.Path(path).exists())

    def test_command_gets_request_on_stdin(self):
        hook, runner, _config = self.make("command", lambda a, i: support.ok(b'{"choice":"action","confidence":1}'))
        self.assertEqual(hook.classify("t", "b"), triage.Verdict("action", 1.0))
        argv, input_bytes, timeout = runner.calls[0]
        self.assertEqual(argv, HOOK_COMMAND)
        self.assertEqual(json.loads(input_bytes), {"state": "t | b", "question": triage.question()["cls"]})
        self.assertEqual(timeout, 25)

    def test_every_failure_is_none(self):
        def raising(argv, input_bytes):
            raise proc.RunnerError("runner error: triage-hook timed out after 25 s")

        failures = [raising, lambda a, i: support.failed(3), lambda a, i: support.ok(b"garbage")]
        for kind in ("jev", "command"):
            for handler in failures:
                with self.subTest(kind=kind, handler=handler):
                    hook, _runner, _config = self.make(kind, handler)
                    self.assertIsNone(hook.classify("t", "b"))

    def test_none_runs_nothing(self):
        config = support.make_config(self.root)
        runner = support.FakeRunner()
        self.assertIsNone(triage.Triage(config, runner).classify("t", "b"))
        self.assertEqual(runner.calls, [])


class DecideTest(support.ScratchCase):
    def config(self, **authority):
        return support.make_config(self.root, authority=authority or None)

    def test_decision_table(self):
        config = self.config()
        cases = [
            (None, ("deliver", "no-triage")),
            (triage.Verdict("action", 0.1), ("deliver", "action")),
            (triage.Verdict("noise", 0.85), ("noise", "noise p=0.85")),
            (triage.Verdict("noise", 0.84), ("deliver", "unsure noise p=0.84")),
            (triage.Verdict("status", 0.8), ("digest", "status p=0.80")),
            (triage.Verdict("status", 0.79), ("deliver", "unsure status p=0.79")),
        ]
        for verdict, expected in cases:
            with self.subTest(verdict=verdict):
                self.assertEqual(triage.decide(message(), verdict, config), expected)

    def test_authority_sender_never_bypasses_while_the_store_attests_nobody(self):
        # Fail closed: the store exposes no sender attestation, so authority.senders grants nothing, even to a
        # Message built with attested=True by a caller.
        config = self.config(senders=[support.AUTHORITY_ID])
        noise = triage.Verdict("noise", 0.99)
        for attested in (True, False):
            with self.subTest(attested=attested):
                self.assertEqual(triage.decide(message(sender=support.AUTHORITY_ID, attested=attested), noise,
                                               config), ("noise", "noise p=0.99"))

    def test_bypass_by_lead_and_priority(self):
        config = self.config(bypass_leads=["STOP", "FIX-FIRST"], bypass_priority=9)
        noise = triage.Verdict("noise", 0.99)
        self.assertEqual(triage.decide(message(title="  stop now"), noise, config), ("deliver", "bypass"))
        self.assertEqual(triage.decide(message(title="FIX-FIRST: x"), noise, config), ("deliver", "bypass"))
        self.assertEqual(triage.decide(message(title="STOPPED"), noise, config), ("noise", "noise p=0.99"))
        self.assertEqual(triage.decide(message(title="please STOP"), noise, config), ("noise", "noise p=0.99"))
        self.assertEqual(triage.decide(message(priority=9), noise, config), ("deliver", "bypass"))
        self.assertEqual(triage.decide(message(priority=8), noise, config), ("noise", "noise p=0.99"))

    def test_lead_metacharacters_are_literal(self):
        config = self.config(bypass_leads=["a.b"])
        noise = triage.Verdict("noise", 0.99)
        self.assertEqual(triage.decide(message(title="a.b go"), noise, config), ("deliver", "bypass"))
        self.assertEqual(triage.decide(message(title="axb go"), noise, config), ("noise", "noise p=0.99"))


if __name__ == "__main__":
    unittest.main()
