"""No message value reaches a shell, an ssh command string or a tmux argument: it travels as one argv element in
equals form (ai-memory) or on stdin (tmux, triage), and config values that become arguments are validated."""

import io
import json
import shlex
import sys
import unittest

import a2a_lane
from a2alib import config as cfgmod, memory, transport as tmod, triage

from tests import support

HOSTILE = [
    "$(touch pwned)",
    "`touch pwned`",
    "a; touch pwned",
    "a && touch pwned | cat > pwned",
    "line one\nline two\r\n",
    "Enter",
    "C-c",
    "-oProxyCommand=touch pwned",
    "--help",
    "'\"\\",
    "\x1b[2J\x1b]0;title\x07",
    "\u202eevil\u2028next",
    "${IFS}touch${IFS}pwned",
    "~/../../etc/passwd",
]
FAKE_BIN = """#!{python} -I
import json, os, pathlib, sys
pathlib.Path(os.environ["AI_MEMORY_DB"] + ".argv.json").write_text(json.dumps(sys.argv[1:]))
sys.stdout.write('{{"id": "row-9"}}')
"""


def fake_memory_bin(root):
    path = root / "fake-ai-memory"
    path.write_text(FAKE_BIN.format(python=sys.executable), encoding="utf-8")
    path.chmod(0o700)
    return path


class NotifyArgvTest(support.ScratchCase):
    def test_hostile_title_and_payload_are_single_equals_arguments(self):
        config = support.make_config(self.root)
        for value in HOSTILE:
            with self.subTest(value=value):
                argv = memory.notify_argv(config, support.PEER_ID, value, value)
                self.assertEqual(len(argv), 10)
                self.assertEqual(argv[5], "--title=" + value)
                self.assertEqual(argv[6], "--payload=" + value)

    def test_option_like_target_is_refused(self):
        config = support.make_config(self.root)
        for target in ("-oProxyCommand=x", "--help", "a b", "a;b", "$(id)", "a\nb", ""):
            with self.subTest(target=target):
                with self.assertRaises(memory.MemoryError_) as caught:
                    memory.notify_argv(config, target, "t", "p")
                self.assertEqual(str(caught.exception), "target agent id does not match agent.id_pattern")

    def test_lane_program_passes_values_through_unchanged(self):
        """End to end through a real child process: the argv the binary sees, and no side effect."""
        bin_path = fake_memory_bin(self.root)
        title, payload = "$(touch pwned); `id` | C-c\nEnter", "-oProxyCommand=touch pwned && rm -rf ~"
        config = support.write_config(self.root, support.document(self.root, memory={
            "bin": str(bin_path), "db": str(self.root / "a2a.db")}))
        out = io.StringIO()
        code = a2a_lane.main(["--config", str(config), "send", "--to", support.PEER_ID, "--title", title,
                              "--payload", payload], stdout=out)
        self.assertEqual(code, 0)
        self.assertEqual(out.getvalue(), "sent row-9\n")
        seen = json.loads((self.root / "a2a.db.argv.json").read_text(encoding="utf-8"))
        self.assertEqual(seen, ["--db=%s" % (self.root / "a2a.db"), "--agent-id=agent-under-test", "notify",
                                "--target-agent-id=peer-agent", "--title=" + title, "--payload=" + payload,
                                "--priority=5", "--tier=mid", "--json"])
        self.assertEqual(sorted(p.name for p in self.root.iterdir()),
                         ["a2a.db.argv.json", "config.json", "fake-ai-memory"])


class TmuxInjectionTest(support.ScratchCase):
    def make(self, kind, **transport):
        sections = support.tmux_sections(kind)
        sections["transport"].update(transport)
        config = support.make_config(self.root, **sections)
        pane = support.FakePane()
        runner = support.FakeRunner(pane.handle)
        return tmod.build_transport(config, runner=runner, sleep=lambda _s: None), runner, pane

    def test_text_only_travels_on_stdin(self):
        """The argv of a send is the same whatever the text; the text is only the load-buffer input."""
        for kind in ("tmux", "tmux-ssh"):
            baseline, base_runner, _pane = self.make(kind)
            baseline.send("plain")
            expected_argvs = [c[0] for c in base_runner.calls]
            for value in HOSTILE:
                with self.subTest(kind=kind, value=value):
                    target, runner, pane = self.make(kind)
                    target.send(value)
                    self.assertEqual([c[0] for c in runner.calls], expected_argvs)
                    inputs = [c[1] for c in runner.calls if c[1] is not None]
                    self.assertEqual(inputs, [tmod.textmod.sanitize(value).encode("utf-8")])
                    self.assertEqual(pane.keys, [tmod.ENTER_KEY])
                    self.assertNotIn("\n", pane.submitted[0])

    def test_enter_and_key_names_are_never_arguments(self):
        target, runner, pane = self.make("tmux")
        target.send("C-c")
        send_keys = [c[0] for c in runner.calls if "send-keys" in c[0]]
        self.assertEqual(send_keys, [["tmux", "send-keys", "-t", support.TARGET, tmod.ENTER_KEY]])
        self.assertEqual(pane.submitted, ["C-c"])

    def test_ssh_remote_string_round_trips(self):
        target, runner, _pane = self.make("tmux-ssh", target="s$HOME:1", ssh_options=["-oBatchMode=yes"])
        target.send("x")
        for argv, _input, _timeout in runner.calls:
            self.assertEqual(argv[:4], ["ssh", "-oBatchMode=yes", "--", support.SSH_HOST])
            self.assertEqual(len(argv), 5)
            self.assertEqual(shlex.split(argv[4])[0], "tmux")
        targeted = [c[0][4] for c in runner.calls if "-t" in shlex.split(c[0][4])]
        self.assertEqual(len(targeted), 2)
        for remote in targeted:
            self.assertIn(" 's$HOME:1'", remote)
            self.assertIn("s$HOME:1", shlex.split(remote))

    def test_option_like_target_and_host_are_refused(self):
        cases = [
            ({"target": "-oProxyCommand=x"}, "config error: transport.target must match %s" % cfgmod.TARGET_RE.pattern),
            ({"target": "a;b"}, "config error: transport.target must match %s" % cfgmod.TARGET_RE.pattern),
            ({"target": "$(id)"}, "config error: transport.target must match %s" % cfgmod.TARGET_RE.pattern),
            ({"ssh_host": "-oProxyCommand=x"},
             "config error: transport.ssh_host must not start with '-' or hold whitespace"),
            ({"ssh_host": "a b"}, "config error: transport.ssh_host must not start with '-' or hold whitespace"),
            ({"ssh_host": "a\nb"}, "config error: transport.ssh_host must not start with '-' or hold whitespace"),
        ]
        for override, expected in cases:
            with self.subTest(override=override):
                sections = support.tmux_sections("tmux-ssh")
                sections["transport"].update(override)
                with self.assertRaises(cfgmod.ConfigError) as caught:
                    support.make_config(self.root, **sections)
                self.assertEqual(str(caught.exception), expected)


class TriageInjectionTest(support.ScratchCase):
    def test_command_hook_gets_text_on_stdin_only(self):
        hook = ["triage-hook"]
        config = support.make_config(self.root, triage={"kind": "command", "command": hook})
        runner = support.FakeRunner(lambda a, i: support.ok(b'{"choice": "action", "confidence": 1}'))
        for value in HOSTILE:
            with self.subTest(value=value):
                triage.Triage(config, runner).classify(value, value)
                argv, input_bytes, _timeout = runner.calls[-1]
                self.assertEqual(argv, hook)
                self.assertNotIn("\n", json.loads(input_bytes)["state"])


if __name__ == "__main__":
    unittest.main()
