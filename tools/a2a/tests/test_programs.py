"""Every program has a docstring, argparse, explicit exit codes and a --help that names each config key it reads."""

import ast
import io
import subprocess
import sys
from unittest import mock

import a2a_lane
import deliver
import inbox_read
import restart
import send_file
import send_verified as sv
from a2alib import config as cfgmod, memory, transport as tmod

from tests import support

PROGRAMS = {"a2a_lane.py": a2a_lane, "deliver.py": deliver, "inbox_read.py": inbox_read, "restart.py": restart,
            "send_file.py": send_file, "send_verified.py": sv}
HELP_TIMEOUT_SECS = 30
MAIN_GUARD = 'if __name__ == "__main__":\n    sys.exit(main())\n'
NO_CONFIG = "config error: no config file: pass --config or set %s\n" % cfgmod.CONFIG_ENV_VAR


class HelpTest(support.ScratchCase):
    def test_program_set_is_every_top_level_program(self):
        found = sorted(p.name for p in support.TOOLS_DIR.glob("*.py"))
        self.assertEqual(found, sorted(PROGRAMS))

    def test_help_names_every_key_read(self):
        env = {"PATH": "/usr/bin:/bin", "TMPDIR": str(self.root)}
        for name, module in PROGRAMS.items():
            with self.subTest(program=name):
                done = subprocess.run([sys.executable, "-I", str(support.TOOLS_DIR / name), "--help"],
                                      capture_output=True, env=env, timeout=HELP_TIMEOUT_SECS, check=False)
                self.assertEqual(done.returncode, 0, done.stderr)
                out = done.stdout.decode("utf-8")
                self.assertIn(module.__doc__.splitlines()[0], out)
                self.assertIn("Exit codes:", out)
                self.assertIn("--config", out)
                for key in module.READS:
                    self.assertIn("  %s  " % key, out)

    def test_every_read_key_is_documented_and_every_documented_key_is_read(self):
        read = set()
        for name, module in PROGRAMS.items():
            with self.subTest(program=name):
                self.assertEqual(len(module.READS), len(set(module.READS)))
                self.assertLessEqual(set(module.READS), set(cfgmod.KEYS))
                read |= set(module.READS)
        self.assertEqual(set(cfgmod.KEYS) - read, set())

    def test_structure(self):
        for name in PROGRAMS:
            with self.subTest(program=name):
                source = (support.TOOLS_DIR / name).read_text(encoding="utf-8")
                tree = ast.parse(source)
                self.assertTrue(ast.get_docstring(tree))
                self.assertTrue(source.startswith("#!/usr/bin/env python3\n"))
                self.assertTrue(source.endswith(MAIN_GUARD))
                calls = {n.func.attr for n in ast.walk(tree) if isinstance(n, ast.Call)
                         and isinstance(n.func, ast.Attribute)}
                self.assertIn("make_parser", calls)


class ConfigErrorExitTest(support.ScratchCase):
    def test_no_config_is_a_config_error(self):
        cases = (
            (inbox_read, ["--list"], 2),
            (send_file, ["--to", support.PEER_ID, "--file", "x"], 2),
            (deliver, ["--once"], 2),
            (restart, ["--stop-only"], 2),
            (sv, ["--text", "hi"], sv.USAGE),
        )
        for module, argv, code in cases:
            with self.subTest(program=module.__name__):
                err = io.StringIO()
                with mock.patch.dict("os.environ", {}, clear=True):
                    self.assertEqual(module.main(argv, stderr=err), code)
                self.assertEqual(err.getvalue(), NO_CONFIG)

    def test_send_verified_usage_is_64(self):
        with mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(sv.main([]), sv.USAGE)


class SendVerifiedCodesTest(support.ScratchCase):
    def run_pane(self, pane, allow_busy=False, text="hello"):
        config = support.make_config(self.root, **support.tmux_sections())
        target = tmod.build_transport(config, runner=support.FakeRunner(pane.handle), sleep=lambda _s: None)
        return sv.send_verified(target, text, config.timing, allow_busy, sleep=lambda _s: None)

    def test_codes(self):
        cases = (
            ("idle", support.FakePane(), False, sv.SUBMITTED),
            ("stuck", support.FakePane(stuck=True), False, sv.NOT_SUBMITTED),
            ("busy", support.FakePane(busy=True), False, sv.NOT_IDLE),
            ("busy-allowed", support.FakePane(busy=True), True, sv.SUBMITTED_BUSY),
            ("someone-typing", support.FakePane(typed="half"), False, sv.NOT_IDLE),
            ("no-prompt", support.FakePane(prompt=False), False, sv.UNREADABLE),
        )
        for label, pane, allow_busy, code in cases:
            with self.subTest(case=label):
                self.assertEqual(self.run_pane(pane, allow_busy), code)
                if code in (sv.SUBMITTED, sv.SUBMITTED_BUSY):
                    self.assertEqual(pane.submitted, ["hello"])
                else:
                    self.assertEqual(pane.submitted, [])

    def test_someone_elses_typing_is_never_touched(self):
        pane = support.FakePane(typed="half")
        self.run_pane(pane, allow_busy=True)
        self.assertEqual(pane.typed, "half")
        self.assertEqual(pane.keys, [])

    def test_unreachable_pane_is_1(self):
        pane = support.FakePane()
        pane.fail = 1
        self.assertEqual(self.run_pane(pane), sv.NO_PANE)

    def test_text_is_one_line_and_cut(self):
        pane = support.FakePane()
        self.assertEqual(self.run_pane(pane, text="a\nb\x1b" + "c" * 10_000), sv.SUBMITTED)
        (sent,) = pane.submitted
        self.assertNotIn("\n", sent)
        self.assertTrue(sent.endswith(sv.CUT_MARK))
        self.assertEqual(len(sent), cfgmod.TIMING["pane_limit_chars"][0])


class InboxReadTest(support.ScratchCase):
    def main(self, argv, rows):
        config_path = support.write_config(self.root, support.document(self.root))
        runner = support.FakeRunner(lambda _argv, _input: support.ok(support.inbox_json(rows)))
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(inbox_read.cli, "runner_for", return_value=runner):
            code = inbox_read.main(["--config", str(config_path)] + argv, stdout=out, stderr=err)
        return code, out.getvalue(), err.getvalue()

    def test_list_and_whole(self):
        rows = [support.row("r1", title="first\x1b[2J", payload="line1\nline2\x07")]
        self.assertEqual(self.main(["--list"], rows), (0, "r1 p5 %s (claimed): first [2J\n" % support.PEER_ID, ""))
        code, out, _err = self.main(["--id", "r1"], rows)
        self.assertEqual(code, 0)
        self.assertTrue(out.endswith("\nline1\nline2 \n"))

    def test_missing_id_is_3(self):
        self.assertEqual(self.main(["--id", "nope\nx"], []),
                         (inbox_read.EXIT_NOT_FOUND, "",
                          "error: no message with id nope x in the inbox or among held messages\n"))

    def test_failed_inbox_call_is_1(self):
        config_path = support.write_config(self.root, support.document(self.root))
        err = io.StringIO()
        runner = support.FakeRunner(lambda _argv, _input: support.failed(7))
        with mock.patch.object(inbox_read.cli, "runner_for", return_value=runner):
            self.assertEqual(inbox_read.main(["--config", str(config_path), "--list"], stderr=err), 1)
        self.assertTrue(err.getvalue().startswith("error: "))


class SendFileTest(support.ScratchCase):
    def main(self, path):
        config_path = support.write_config(self.root, support.document(self.root))
        runner = support.FakeRunner(lambda _argv, _input: support.ok(b'{"id": "row-1"}'))
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(send_file.cli, "runner_for", return_value=runner):
            code = send_file.main(["--config", str(config_path), "--to", support.PEER_ID, "--file", str(path)],
                                  stdout=out, stderr=err)
        return code, out.getvalue(), err.getvalue(), runner

    def test_bad_files_are_3_and_send_nothing(self):
        big = self.root / "big.txt"
        big.write_bytes(b"x" * (memory.MAX_PAYLOAD_BYTES + 1))
        latin = self.root / "latin.txt"
        latin.write_bytes(b"\xff\xfe")
        missing = self.root / "missing.txt"
        cases = (
            (big, "error: %s is larger than %d bytes\n" % (big, memory.MAX_PAYLOAD_BYTES)),
            (latin, "error: %s is not UTF-8 text\n" % latin),
            (missing, "error: cannot read %s: No such file or directory\n" % missing),
        )
        for path, expected in cases:
            with self.subTest(path=path.name):
                code, out, err, runner = self.main(path)
                self.assertEqual((code, out, err), (send_file.EXIT_BAD_FILE, "", expected))
                self.assertEqual(runner.calls, [])

    def test_sends_whole_file(self):
        path = self.root / "note.txt"
        path.write_text("x" * memory.MAX_PAYLOAD_BYTES, encoding="utf-8")
        code, out, err, runner = self.main(path)
        self.assertEqual((code, out, err), (0, "sent row-1 (%d bytes)\n" % memory.MAX_PAYLOAD_BYTES, ""))
        (argv, _input, _timeout), = runner.calls
        self.assertIn("--title=note.txt", argv)
