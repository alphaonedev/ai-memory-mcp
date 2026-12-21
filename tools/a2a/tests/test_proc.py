"""The shared runner runs real children through argument lists only, bounds their output and time, and passes only the
allow-listed environment."""

import json
import sys
import time

from a2alib import config as cfgmod, proc

from tests import support

PYTHON = sys.executable
SMALL_LIMIT = 4096
SHORT_TIMEOUT = 0.5
FAST_RETURN_CEILING_SECS = 5.0
METACHARACTERS = "a; touch pwned && $(id) `id` | cat > x\nnext"
MISSING_BIN = "a2a-test-no-such-binary-10784"


def child(code):
    """argv for an isolated python child running `code`."""
    return [PYTHON, "-I", "-c", code]


class RunnerTest(support.ScratchCase):
    def setUp(self):
        super().setUp()
        self.run = proc.make_runner({"PATH": "/usr/bin:/bin"})

    def test_result_fields(self):
        result = self.run(child("import sys; sys.stdout.write('out'); sys.stderr.write('err'); sys.exit(3)"),
                          timeout=10)
        self.assertEqual(result, proc.RunResult(3, b"out", b"err"))

    def test_stdin_is_passed(self):
        result = self.run(child("import sys; sys.stdout.buffer.write(sys.stdin.buffer.read()[::-1])"),
                          input_bytes=b"abc\x00def", timeout=10)
        self.assertEqual(result.stdout, b"fed\x00cba")

    def test_no_input_means_empty_stdin(self):
        result = self.run(child("import sys; print(len(sys.stdin.read()))"), timeout=10)
        self.assertEqual(result.stdout.strip(), b"0")

    def test_metacharacters_stay_one_literal_argument(self):
        result = self.run(child("import json, sys; print(json.dumps(sys.argv[1:]))") + [METACHARACTERS],
                          timeout=10)
        self.assertEqual(json.loads(result.stdout), [METACHARACTERS])

    def test_overflow_kills_and_names_the_bound(self):
        runner = proc.make_runner({"PATH": "/usr/bin:/bin"}, limit=SMALL_LIMIT)
        started = time.monotonic()
        with self.assertRaises(proc.RunnerError) as caught:
            runner(child("import sys\nwhile True: sys.stdout.write('x' * 65536)"), timeout=30)
        self.assertEqual(str(caught.exception), "runner error: %s wrote more than %d bytes" % (PYTHON, SMALL_LIMIT))
        self.assertLess(time.monotonic() - started, FAST_RETURN_CEILING_SECS)

    def test_stderr_overflow_too(self):
        runner = proc.make_runner({"PATH": "/usr/bin:/bin"}, limit=SMALL_LIMIT)
        with self.assertRaises(proc.RunnerError) as caught:
            runner(child("import sys\nwhile True: sys.stderr.write('x' * 65536)"), timeout=30)
        self.assertEqual(str(caught.exception), "runner error: %s wrote more than %d bytes" % (PYTHON, SMALL_LIMIT))

    def test_output_at_the_bound_is_kept(self):
        runner = proc.make_runner({"PATH": "/usr/bin:/bin"}, limit=SMALL_LIMIT)
        result = runner(child("import sys; sys.stdout.write('y' * %d)" % SMALL_LIMIT), timeout=10)
        self.assertEqual(result.stdout, b"y" * SMALL_LIMIT)

    def test_timeout_is_exact_and_fast(self):
        started = time.monotonic()
        with self.assertRaises(proc.RunnerError) as caught:
            self.run(child("import time; time.sleep(60)"), timeout=SHORT_TIMEOUT)
        self.assertEqual(str(caught.exception), "runner error: %s timed out after %s s" % (PYTHON, SHORT_TIMEOUT))
        self.assertLess(time.monotonic() - started, FAST_RETURN_CEILING_SECS)

    def test_missing_binary(self):
        with self.assertRaises(proc.RunnerError) as caught:
            self.run([MISSING_BIN, "--help"], timeout=10)
        self.assertEqual(str(caught.exception), "runner error: cannot run %s: No such file or directory" % MISSING_BIN)

    def test_argv_must_be_a_list_of_strings(self):
        for argv in ("echo hi", [], ["echo", 1], ("echo",), None):
            with self.subTest(argv=argv):
                with self.assertRaises(proc.RunnerError) as caught:
                    self.run(argv, timeout=10)
                self.assertEqual(str(caught.exception), "runner error: argv must be a non-empty list of strings")


class ChildEnvTest(support.ScratchCase):
    def test_only_the_allow_list_and_config_values_pass(self):
        root = support.scratch(self)
        config = support.make_config(root)
        environ = {"PATH": "/usr/bin", "HOME": "/home/someone", "LANG": "C.UTF-8", "TZ": "UTC",
                   support.SECRET_ENV: support.SECRET_VALUE, "SSH_AUTH_SOCK": "agent.sock",
                   "AI_MEMORY_DB": "elsewhere.db", "LD_PRELOAD": "evil.so", "PYTHONPATH": "evil"}
        self.assertEqual(cfgmod.child_env(config, environ), {
            "PATH": "/usr/bin", "HOME": "/home/someone", "LANG": "C.UTF-8", "TZ": "UTC",
            "AI_MEMORY_DB": str(root / "a2a.db"), "TMPDIR": str(root / "tmp")})

    def test_the_child_sees_that_environment_only(self):
        root = support.scratch(self)
        config = support.make_config(root)
        env = cfgmod.child_env(config, {"PATH": "/usr/bin:/bin", support.SECRET_ENV: support.SECRET_VALUE})
        result = proc.make_runner(env)(child("import json, os; print(json.dumps(sorted(os.environ)))"), timeout=10)
        seen = set(json.loads(result.stdout)) - {"LC_CTYPE"}  # the interpreter may set LC_CTYPE itself
        self.assertEqual(seen, {"PATH", "AI_MEMORY_DB", "TMPDIR"})
