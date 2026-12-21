"""Source ratchet: every literal and comment in the shipped tools is an allow-listed site.

The invariant: no host, absolute node path, agent id, address, port, key, token or binary location appears in the
tracked source of tools/a2a. It is enforced as an allowlist, never a list of forbidden spellings: every str, bytes,
int and float constant (docstrings included) and every comment in every shipped file must be listed, per file, in
literal_allowlist.json, and every other kind of file under tools/a2a fails. A new literal of any form (a bare
string, a named constant, a value copied from another file, a table entry, an f-string part, a file in a new
subdirectory, a comment, a non-Python file) is red until a reviewer adds it to the allowlist. A listed literal that
no longer appears is red too, so the list only shrinks with the code.

Left-out paths are listed in the allowlist file with their reason.
"""

import ast
import io
import json
import shutil
import tokenize
import unittest
from pathlib import Path

from tests import support

ALLOWLIST_PATH = Path(__file__).resolve().parent / "literal_allowlist.json"
PY_SUFFIX = ".py"
SKIPPED_TYPES = (bool,)
LITERAL_TYPES = (str, bytes, int, float)


def load_allowlist(path=ALLOWLIST_PATH):
    with open(path, "rb") as handle:
        return json.load(handle)


def literal_sites(source):
    """(set of literal reprs, set of comment texts) of one Python source text."""
    literals = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Constant) and isinstance(node.value, LITERAL_TYPES) \
                and not isinstance(node.value, SKIPPED_TYPES):
            literals.add(repr(node.value))
    comments = set()
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type == tokenize.COMMENT:
            comments.add(token.string)
    return literals, comments


def excluded(rel, allowlist):
    parts = Path(rel).parts
    if any(part in allowlist["ignored_dir_names"] for part in parts[:-1]):
        return True
    return any(rel == path or rel.startswith(path + "/") for path in allowlist["excluded"])


def check_tree(root, allowlist):
    """Every violation under `root` (the tools/a2a directory), one line each, sorted."""
    failures = []
    seen = set()
    for path in sorted(p for p in Path(root).rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        if excluded(rel, allowlist):
            continue
        listed = allowlist["files"].get(rel)
        if path.suffix != PY_SUFFIX:
            failures.append("%s: file is not a Python source and is not excluded" % rel)
            continue
        if listed is None:
            failures.append("%s: file is not in the allowlist" % rel)
            listed = {"literals": [], "comments": []}
        seen.add(rel)
        literals, comments = literal_sites(path.read_text(encoding="utf-8"))
        for value in sorted(literals - set(listed["literals"])):
            failures.append("%s: literal %s is not in the allowlist" % (rel, value))
        for text in sorted(comments - set(listed["comments"])):
            failures.append("%s: comment %r is not in the allowlist" % (rel, text))
        for value in sorted(set(listed["literals"]) - literals):
            failures.append("%s: allowlisted literal %s no longer appears; remove it" % (rel, value))
        for text in sorted(set(listed["comments"]) - comments):
            failures.append("%s: allowlisted comment %r no longer appears; remove it" % (rel, text))
    for rel in sorted(set(allowlist["files"]) - seen):
        failures.append("%s: allowlisted file does not exist" % rel)
    return failures


class AllowlistShapeTest(unittest.TestCase):
    def test_every_left_out_path_has_a_reason(self):
        allowlist = load_allowlist()
        self.assertEqual(sorted(allowlist), ["excluded", "files", "ignored_dir_names"])
        for table in ("excluded", "ignored_dir_names"):
            for path, reason in allowlist[table].items():
                with self.subTest(path=path):
                    self.assertIsInstance(reason, str)
                    self.assertGreater(len(reason.split()), 3)
        self.assertEqual(sorted(allowlist["excluded"]), ["README.md", "examples", "tests"])
        self.assertEqual(sorted(allowlist["ignored_dir_names"]), ["__pycache__"])

    def test_every_file_entry_is_sorted_and_unique(self):
        for rel, entry in load_allowlist()["files"].items():
            with self.subTest(file=rel):
                self.assertEqual(sorted(entry), ["comments", "literals"])
                for key in ("comments", "literals"):
                    self.assertEqual(entry[key], sorted(set(entry[key])))


class SourceRatchetTest(unittest.TestCase):
    def test_tree_matches_allowlist(self):
        failures = check_tree(support.TOOLS_DIR, load_allowlist())
        self.assertEqual(failures, [], "\n" + "\n".join(failures))


class MutantTest(support.ScratchCase):
    """One mutant per form the construct can take; each must turn the ratchet red with its exact line."""

    def setUp(self):
        super().setUp()
        self.tree = self.root / "a2a"
        allowlist = load_allowlist()
        shutil.copytree(support.TOOLS_DIR, self.tree,
                        ignore=shutil.ignore_patterns(*allowlist["ignored_dir_names"]))
        self.allowlist = allowlist
        self.assertEqual(check_tree(self.tree, allowlist), [])

    def append(self, rel, text):
        path = self.tree / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(text)

    def red(self, *expected):
        failures = check_tree(self.tree, self.allowlist)
        for line in expected:
            self.assertIn(line, failures)
        return failures

    def test_string_literal(self):
        self.append("deliver.py", '\nprint("ssh peer-host.example.invalid")\n')
        self.red("deliver.py: literal 'ssh peer-host.example.invalid' is not in the allowlist")

    def test_named_constant(self):
        self.append("a2alib/transport.py", "\nDEFAULT_PORT = 9077\n")
        self.red("a2alib/transport.py: literal 9077 is not in the allowlist")

    def test_alias_of_a_value_allowed_elsewhere(self):
        # A literal allowed in one file is not allowed in another: the allowlist is per file.
        allowed = sorted(set(self.allowlist["files"]["a2alib/config.py"]["literals"])
                         - set(self.allowlist["files"]["restart.py"]["literals"]))
        value = next(v for v in allowed if v.startswith("'"))
        self.append("restart.py", "\nPEER = %s\n" % value)
        self.red("restart.py: literal %s is not in the allowlist" % value)

    def test_split_string_and_fstring_parts(self):
        self.append("send_file.py", '\nHOST = "10.0." + "0.1"\nURL = f"http://{HOST}:8080/hook"\n')
        self.red("send_file.py: literal '10.0.' is not in the allowlist",
                 "send_file.py: literal '0.1' is not in the allowlist",
                 "send_file.py: literal 'http://' is not in the allowlist",
                 "send_file.py: literal ':8080/hook' is not in the allowlist")

    def test_bytes_and_float(self):
        self.append("a2alib/proc.py", '\nTOKEN = b"tok-0123"\nWAIT = 12.5\n')
        self.red("a2alib/proc.py: literal b'tok-0123' is not in the allowlist",
                 "a2alib/proc.py: literal 12.5 is not in the allowlist")

    def test_table(self):
        self.append("a2alib/config.py", '\nPEERS = {"lead": ("node-2.lan", 22), "lanes": ["ai:x"]}\n')
        self.red("a2alib/config.py: literal 'node-2.lan' is not in the allowlist",
                 "a2alib/config.py: literal 'ai:x' is not in the allowlist")

    def test_file_in_a_subdirectory(self):
        self.append("a2alib/extra/peers.py", 'PEER = "node-2"\n')
        self.red("a2alib/extra/peers.py: file is not in the allowlist",
                 "a2alib/extra/peers.py: literal 'node-2' is not in the allowlist")

    def test_comment(self):
        self.append("inbox_read.py", "\n# the lead lives on node-2.lan:22\n")
        self.red("inbox_read.py: comment '# the lead lives on node-2.lan:22' is not in the allowlist")

    def test_docstring(self):
        path = self.tree / "a2a_lane.py"
        path.write_text(path.read_text(encoding="utf-8").replace('"""', '"""Runs on node-2. ', 1), encoding="utf-8")
        failures = self.red()
        self.assertTrue(any(line.startswith("a2a_lane.py: literal ") and "Runs on node-2. " in line
                            and line.endswith(" is not in the allowlist") for line in failures), failures)

    def test_non_python_file(self):
        self.append("bin/send.sh", "ssh node-2 tmux send-keys\n")
        self.append("a2alib/peers.toml", "host = 'node-2'\n")
        self.red("bin/send.sh: file is not a Python source and is not excluded",
                 "a2alib/peers.toml: file is not a Python source and is not excluded")

    def test_removed_literal_is_stale(self):
        path = self.tree / "send_file.py"
        path.write_text(path.read_text(encoding="utf-8").replace("EXIT_BAD_FILE = 3", "EXIT_BAD_FILE = 0 + 0"),
                        encoding="utf-8")
        self.red("send_file.py: allowlisted literal 3 no longer appears; remove it")

    def test_removed_file_is_stale(self):
        (self.tree / "send_file.py").unlink()
        self.red("send_file.py: allowlisted file does not exist")

    def red_site(self, *prefixes):
        """Each prefix is `<file>: <site>`; the ratchet must report that site as new or as over its listed count."""
        failures = check_tree(self.tree, self.allowlist)
        for prefix in prefixes:
            self.assertTrue(any(line == prefix or line.startswith(prefix + " ") for line in failures),
                            "%r not reported in %r" % (prefix, failures))
        return failures

    # Reuse of allowlisted fragments: a site is a (file, enclosing scope, AST node kind, value) and is counted.

    def test_join_reuses_allowed_fragments(self):
        self.append("a2alib/config.py", "\nDEFAULT_STATE = '/'.join(('', 'tmp'))\n")
        self.red_site("a2alib/config.py: literal <module> Tuple.elts 'tmp'",
                      "a2alib/config.py: call <module> <Constant>.join")

    def test_join_forms_a_host(self):
        self.append("a2alib/state.py", "\nHOST = '.'.join(('dev', 'run'))\n")
        self.red_site("a2alib/state.py: literal <module> Tuple.elts 'dev'",
                      "a2alib/state.py: call <module> <Constant>.join")

    def test_concat_of_allowed_values(self):
        self.append("a2alib/config.py",
                    "\nASSEMBLED = '  %s  %s' + ' (absent, down or unsure always means deliver)'\n")
        self.red_site("a2alib/config.py: literal <module> BinOp.left '  %s  %s'",
                      "a2alib/config.py: op <module> BinOp.Add")

    def test_same_value_again_in_the_same_scope(self):
        self.append("a2alib/config.py", '\nDEFAULT_TIER_AGAIN = "mid"\n')
        self.red("a2alib/config.py: literal <module> Assign.value 'mid' appears 2 times; the allowlist has 1")

    # Assembly with no new literal at all: concatenation, f-string, join, %, format, arithmetic.

    def test_concat_of_names(self):
        self.append("a2alib/config.py", "\nJOINED = DEFAULT_SSH_BIN + DEFAULT_TMUX_BIN\n")
        self.red_site("a2alib/config.py: op <module> BinOp.Add")

    def test_fstring_of_names(self):
        self.append("a2alib/config.py", '\nJOINED = f"{DEFAULT_SSH_BIN}{DEFAULT_TMUX_BIN}"\n')
        self.red_site("a2alib/config.py: op <module> JoinedStr")

    def test_join_of_names(self):
        self.append("a2alib/config.py", "\nJOINED = DEFAULT_SSH_BIN.join(SECTIONS)\n")
        self.red_site("a2alib/config.py: call <module> DEFAULT_SSH_BIN.join")

    def test_percent_of_names(self):
        self.append("a2alib/config.py", "\nJOINED = DEFAULT_SSH_BIN % DEFAULT_TMUX_BIN\n")
        self.red_site("a2alib/config.py: op <module> BinOp.Mod")

    def test_format_of_names(self):
        self.append("a2alib/config.py", "\nJOINED = DEFAULT_SSH_BIN.format(DEFAULT_TMUX_BIN)\n")
        self.red_site("a2alib/config.py: call <module> DEFAULT_SSH_BIN.format")

    def test_port_arithmetic(self):
        self.append("a2alib/transport.py", "\nPORT = 1024 * 8 + 1000\n")
        self.red_site("a2alib/transport.py: literal <module> BinOp.right 1000",
                      "a2alib/transport.py: op <module> BinOp.Mult")

    def test_port_arithmetic_of_names(self):
        self.append("a2alib/config.py", "\nPORT = MAX_PATTERNS * MAX_PATTERN_CHARS\n")
        self.red_site("a2alib/config.py: op <module> BinOp.Mult")

    # Every tracked file is covered, tests and examples included; only the bytecode cache is skipped.

    def test_example_python_file(self):
        self.append("examples/peers.py", 'HOST = "node-2.lan"\n')
        self.red("examples/peers.py: file is not in the allowlist",
                 "examples/peers.py: literal <module> Assign.value 'node-2.lan' is not in the allowlist")

    def test_example_hosts_file(self):
        self.append("examples/hosts.py", 'HOST = "node-2.lan"\n')
        self.red("examples/hosts.py: file is not in the allowlist",
                 "examples/hosts.py: literal <module> Assign.value 'node-2.lan' is not in the allowlist")

    def test_example_config_line(self):
        self.append("examples/config.toml", '\npeer = "node-2.lan"\n')
        self.red("examples/config.toml: line peer = \"node-2.lan\" is not in the allowlist")

    def test_readme_line(self):
        self.append("README.md", "\nThe lead lives on node-2.lan.\n")
        self.red("README.md: line The lead lives on node-2.lan. is not in the allowlist")

    def test_test_tree_file(self):
        self.append("tests/peers.py", 'PEER_HOST = "node-2.lan"\n')
        self.red("tests/peers.py: file is not in the allowlist",
                 "tests/peers.py: literal <module> Assign.value 'node-2.lan' is not in the allowlist")

    def test_source_in_bytecode_cache(self):
        self.append("a2alib/__pycache__/hosts.py", 'HOST = "node-2.lan"\n')
        self.red("a2alib/__pycache__/hosts.py: file in a bytecode cache directory is not interpreter bytecode")

    def test_shipped_module_imports_test_tree(self):
        self.append("tests/peers.py", 'PEER_HOST = "node-2.lan"\n')
        self.append("deliver.py", "\nfrom tests.peers import PEER_HOST\nimport tests.support\n")
        self.red("deliver.py: shipped module imports tests.peers.PEER_HOST from the test or example tree",
                 "deliver.py: shipped module imports tests.support from the test or example tree",
                 "deliver.py: import <module> tests.peers.PEER_HOST is not in the allowlist")

    # Process and network spawning: refused outright, and every call site is allowlisted besides.

    def test_os_system(self):
        self.append("a2alib/transport.py", "\ndef ring(cmd):\n    os.system(cmd)\n")
        self.red("a2alib/transport.py: call os.system in ring is never allowed",
                 "a2alib/transport.py: call ring os.system is not in the allowlist")

    def test_os_popen(self):
        self.append("a2alib/proc.py", "\ndef ring(cmd):\n    return os.popen(cmd).read()\n")
        self.red("a2alib/proc.py: call os.popen in ring is never allowed",
                 "a2alib/proc.py: call ring os.popen is not in the allowlist")

    def test_shell_true(self):
        self.append("a2alib/proc.py", "\ndef ring(argv):\n    return subprocess.run(argv, shell=True)\n")
        self.red("a2alib/proc.py: shell= in ring is never allowed",
                 "a2alib/proc.py: literal ring keyword[shell].value True is not in the allowlist")

    def test_shell_from_a_name(self):
        self.append("a2alib/proc.py", "\ndef ring(argv, flag):\n    return subprocess.run(argv, shell=flag)\n")
        self.red("a2alib/proc.py: shell= in ring is never allowed")

    def test_eval(self):
        self.append("a2alib/triage.py", "\ndef judge(text):\n    return eval(text)\n")
        self.red("a2alib/triage.py: call eval in judge is never allowed",
                 "a2alib/triage.py: call judge eval is not in the allowlist")

    def test_exec(self):
        self.append("a2alib/busy.py", "\ndef judge(text):\n    exec(text)\n")
        self.red("a2alib/busy.py: call exec in judge is never allowed",
                 "a2alib/busy.py: call judge exec is not in the allowlist")

    def test_alias_of_a_spawning_call(self):
        self.append("restart.py", "\nRUN = os.system\n\ndef go(cmd):\n    RUN(cmd)\n")
        self.red("restart.py: call go RUN is not in the allowlist")

    def test_socket_outside_the_webhook_module(self):
        self.append("deliver.py", "\nimport socket\nfrom socket import create_connection\n")
        self.red("deliver.py: import socket in <module> is allowed only in a2alib/transport.py",
                 "deliver.py: import socket.create_connection in <module> is allowed only in a2alib/transport.py",
                 "deliver.py: import <module> socket is not in the allowlist")


if __name__ == "__main__":
    unittest.main()
