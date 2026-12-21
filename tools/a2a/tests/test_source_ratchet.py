"""Source ratchet: every literal, comment, call, import and assembly in tools/a2a is an allow-listed, counted site.

The invariant: no host, absolute node path, agent id, address, port, key, token or binary location appears in the
tracked files of tools/a2a, and no process or network is reached except through the reviewed call sites. It is
enforced as an allowlist of sites, never a list of forbidden spellings. A site is the file, the enclosing scope (the
qualified name of the def or class, or <module>) and what stands there:

  literal <scope> <node kind> <repr>   every str, bytes, int, float, complex and bool constant, docstrings included;
                                       the node kind is the parent AST node and field (Assign.value, BinOp.left,
                                       Tuple.elts, keyword[shell].value, JoinedStr.values, ...)
  comment <scope> <text>               every comment
  call <scope> <dotted callee>         every call (os.system, <Constant>.join, RUN, ...)
  import <scope> <module>              every import and from-import, with its alias
  op <scope> <kind>                    every assembly or arithmetic: BinOp.<op>, AugAssign.<op>, JoinedStr
  line <text>                          every non-blank line of a file that is not Python (README, examples)

Each site carries its count, so a value or construct used once more anywhere, even in the same scope, is red: a
fragment allowed in one place cannot be reassembled at another (join, concatenation, %, format, f-string, arithmetic
on allowed numbers). A listed site that appears fewer times is red too, so the list only shrinks with the code. Every
file under tools/a2a is covered, tests and examples included; the left-out paths and the bytecode cache name are
listed in the allowlist file with their reason, and inside a bytecode cache only interpreter bytecode is skipped.

Some forms are refused even if a reviewer lists them: os.system, os.popen, os.exec*, os.spawn*, os.posix_spawn*,
eval, exec, compile and __import__ calls, any shell= other than shell=False, socket imports outside the webhook
module, and any import of the test or example tree from a module outside the test tree.
"""

import ast
import io
import json
import py_compile
import re
import shutil
import subprocess
import tokenize
import unittest
from collections import Counter
from pathlib import Path

from tests import support

ALLOWLIST_PATH = Path(__file__).resolve().parent / "literal_allowlist.json"
PY_SUFFIX = ".py"
MODULE_SCOPE = "<module>"
SCOPE_NODES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
LITERAL_TYPES = (str, bytes, int, float, complex)
ASSEMBLY_NODES = tuple(node for node in (ast.JoinedStr, getattr(ast, "TemplateStr", None)) if node is not None)
SITE_KINDS = ("literal", "comment", "call", "import", "op", "line")
BYTECODE_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\.[a-z]+-[0-9]+(?:\.opt-[0-9]+)?\.pyc")
NEVER_CALLS = frozenset({"os.system", "os.popen", "eval", "exec", "compile", "__import__"})
NEVER_CALL_PREFIXES = ("os.exec", "os.spawn", "os.posix_spawn")
SHELL_KEYWORD = "shell"
NETWORK_MODULES = frozenset({"socket"})
WEBHOOK_MODULE = "a2alib/transport.py"
TEST_TREE = "tests"
TEST_AND_EXAMPLE_TREES = frozenset({TEST_TREE, "examples"})
GIT_TIMEOUT_SECS = 60


def load_allowlist(path=ALLOWLIST_PATH):
    with open(path, "rb") as handle:
        return json.load(handle)


def dotted(node):
    """The dotted name of a callee: os.system, RUN, <Constant>.join, <Call>.read."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    parts.append(node.id if isinstance(node, ast.Name) else "<%s>" % type(node).__name__)
    return ".".join(reversed(parts))


def imported(node):
    """(module path, site text) for each name an Import or ImportFrom binds."""
    for alias in node.names:
        if isinstance(node, ast.Import):
            name = alias.name
        else:
            base = "." * node.level + (node.module or "")
            name = base + ("." if node.module else "") + alias.name
        yield name, name + (" as " + alias.asname if alias.asname else "")


def python_sites(rel, source):
    """(Counter of sites, list of refusals) of one Python source text."""
    sites = Counter()
    refusals = []
    scopes = []
    shipped = not rel.startswith(TEST_TREE + "/")

    def walk(node, scope, kind):
        if isinstance(node, SCOPE_NODES):
            scope = node.name if scope == MODULE_SCOPE else scope + "." + node.name
            scopes.append((node.lineno, node.end_lineno, scope))
        if isinstance(node, ast.Constant) and isinstance(node.value, LITERAL_TYPES):
            sites["literal %s %s %r" % (scope, kind, node.value)] += 1
        elif isinstance(node, ast.Call):
            name = dotted(node.func)
            sites["call %s %s" % (scope, name)] += 1
            if name in NEVER_CALLS or name.startswith(NEVER_CALL_PREFIXES):
                refusals.append("%s: call %s in %s is never allowed" % (rel, name, scope))
            for keyword in node.keywords:
                if keyword.arg == SHELL_KEYWORD and not (isinstance(keyword.value, ast.Constant)
                                                         and keyword.value.value is False):
                    refusals.append("%s: shell= in %s is never allowed" % (rel, scope))
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for name, text in imported(node):
                sites["import %s %s" % (scope, text)] += 1
                root = name.lstrip(".").split(".")[0]
                if root in NETWORK_MODULES and rel != WEBHOOK_MODULE:
                    refusals.append("%s: import %s in %s is allowed only in %s" % (rel, name, scope, WEBHOOK_MODULE))
                if shipped and root in TEST_AND_EXAMPLE_TREES:
                    refusals.append("%s: shipped module imports %s from the test or example tree" % (rel, name))
        elif isinstance(node, (ast.BinOp, ast.AugAssign)):
            sites["op %s %s.%s" % (scope, type(node).__name__, type(node.op).__name__)] += 1
        elif isinstance(node, ASSEMBLY_NODES):
            sites["op %s %s" % (scope, type(node).__name__)] += 1
        for field, value in ast.iter_fields(node):
            if isinstance(node, ast.keyword):
                child_kind = "keyword[%s].%s" % (node.arg or "**", field)
            else:
                child_kind = "%s.%s" % (type(node).__name__, field)
            for child in value if isinstance(value, list) else [value]:
                if isinstance(child, ast.AST):
                    walk(child, scope, child_kind)

    walk(ast.parse(source, filename=rel), MODULE_SCOPE, "Module.body")
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type == tokenize.COMMENT:
            line = token.start[0]
            inner = [(start, scope) for start, end, scope in scopes if start <= line <= end]
            scope = max(inner)[1] if inner else MODULE_SCOPE
            sites["comment %s %s" % (scope, token.string)] += 1
    return sites, refusals


def text_sites(text):
    return Counter("line " + line for line in text.splitlines() if line.strip())


def file_sites(path, rel):
    """(Counter of sites, list of failures) of one file; an unreadable file is a failure."""
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return Counter(), ["%s: file is not UTF-8 text" % rel]
    if path.suffix != PY_SUFFIX:
        return text_sites(text), []
    try:
        return python_sites(rel, text)
    except (SyntaxError, ValueError) as exc:
        return Counter(), ["%s: file does not parse as Python: %s" % (rel, type(exc).__name__)]


def scan_tree(root, allowlist):
    """({rel: Counter of sites}, failures that do not depend on the listed counts) under `root`."""
    found = {}
    failures = []
    cache_names = allowlist["bytecode_cache"]
    for path in sorted(p for p in Path(root).rglob("*") if p.is_file()):
        rel = path.relative_to(root).as_posix()
        parts = Path(rel).parts
        if rel in allowlist["left_out"]:
            continue
        if any(part in cache_names for part in parts[:-1]):
            if parts[-2] in cache_names and BYTECODE_NAME_RE.fullmatch(parts[-1]):
                continue
            failures.append("%s: file in a bytecode cache directory is not interpreter bytecode" % rel)
            continue
        sites, file_failures = file_sites(path, rel)
        failures.extend(file_failures)
        found[rel] = sites
    return found, failures


def check_tree(root, allowlist):
    """Every violation under `root` (the tools/a2a directory), one line each."""
    found, failures = scan_tree(root, allowlist)
    for rel, sites in found.items():
        listed = allowlist["files"].get(rel)
        if listed is None:
            failures.append("%s: file is not in the allowlist" % rel)
            listed = {}
        for site in sorted(set(sites) | set(listed)):
            have, allowed = sites.get(site, 0), listed.get(site, 0)
            if have == allowed:
                continue
            if allowed == 0:
                failures.append("%s: %s is not in the allowlist" % (rel, site))
            elif have == 0:
                failures.append("%s: allowlisted %s no longer appears; remove it" % (rel, site))
            else:
                failures.append("%s: %s appears %d times; the allowlist has %d" % (rel, site, have, allowed))
    for rel in sorted(set(allowlist["files"]) - set(found)):
        failures.append("%s: allowlisted file does not exist" % rel)
    return failures


class AllowlistShapeTest(unittest.TestCase):
    def test_every_left_out_path_has_a_reason(self):
        allowlist = load_allowlist()
        self.assertEqual(sorted(allowlist), ["bytecode_cache", "files", "left_out"])
        for table in ("left_out", "bytecode_cache"):
            for path, reason in allowlist[table].items():
                with self.subTest(path=path):
                    self.assertIsInstance(reason, str)
                    self.assertGreater(len(reason.split()), 3)
        self.assertEqual(sorted(allowlist["left_out"]), ["tests/literal_allowlist.json"])
        self.assertEqual(sorted(allowlist["bytecode_cache"]), ["__pycache__"])

    def test_every_site_is_well_formed_and_counted(self):
        for rel, entry in load_allowlist()["files"].items():
            with self.subTest(file=rel):
                self.assertIsInstance(entry, dict)
                for site, count in entry.items():
                    self.assertIn(site.split(" ", 1)[0], SITE_KINDS, site)
                    self.assertIs(type(count), int, site)
                    self.assertGreaterEqual(count, 1, site)

    def test_no_listed_call_is_a_refused_form(self):
        for rel, entry in load_allowlist()["files"].items():
            for site in entry:
                kind, _, rest = site.partition(" ")
                if kind == "call":
                    name = rest.split(" ", 1)[1]
                    self.assertFalse(name in NEVER_CALLS or name.startswith(NEVER_CALL_PREFIXES), (rel, site))


class SourceRatchetTest(unittest.TestCase):
    def test_tree_matches_allowlist(self):
        failures = check_tree(support.TOOLS_DIR, load_allowlist())
        self.assertEqual(failures, [], "\n" + "\n".join(failures))


class MutantTest(support.ScratchCase):
    """One mutant per form the construct can take; each must turn the ratchet red with its exact line."""

    def setUp(self):
        super().setUp()
        self.tree = self.root / "a2a"
        listed = self.git(support.TOOLS_DIR, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
        for rel in sorted(set(name for name in listed.split("\0") if name)):
            target = self.tree / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(support.TOOLS_DIR / rel, target)
        self.git(self.root, "init", "-q")
        self.allowlist = load_allowlist()
        self.assertEqual(check_tree(self.tree, self.allowlist), [])

    @staticmethod
    def git(where, *args):
        done = subprocess.run(["git", "-C", str(where), *args], capture_output=True, timeout=GIT_TIMEOUT_SECS,
                              check=True)
        return done.stdout.decode("utf-8")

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
        self.red("deliver.py: literal <module> Call.args 'ssh peer-host.example.invalid' is not in the allowlist")

    def test_named_constant(self):
        self.append("a2alib/transport.py", "\nDEFAULT_PORT = 9077\n")
        self.red("a2alib/transport.py: literal <module> Assign.value 9077 is not in the allowlist")

    def test_alias_of_a_value_allowed_elsewhere(self):
        # A literal allowed in one file is not allowed in another: the allowlist is per file.
        def values(rel):
            return {site.split(" ", 3)[3] for site in self.allowlist["files"][rel] if site.startswith("literal ")}
        value = sorted(v for v in values("a2alib/config.py") - values("restart.py") if v.startswith("'"))[0]
        self.append("restart.py", "\nPEER = %s\n" % value)
        self.red("restart.py: literal <module> Assign.value %s is not in the allowlist" % value)

    def test_alias_of_a_host(self):
        self.append("a2alib/proc.py", '\nHOST = "node-2.lan"\nPEER = HOST\n')
        self.red("a2alib/proc.py: literal <module> Assign.value 'node-2.lan' is not in the allowlist")

    def test_split_string_and_fstring_parts(self):
        self.append("send_file.py", '\nHOST = "10.0." + "0.1"\nURL = f"http://{HOST}:8080/hook"\n')
        self.red("send_file.py: literal <module> BinOp.left '10.0.' is not in the allowlist",
                 "send_file.py: literal <module> BinOp.right '0.1' is not in the allowlist",
                 "send_file.py: literal <module> JoinedStr.values 'http://' is not in the allowlist",
                 "send_file.py: literal <module> JoinedStr.values ':8080/hook' is not in the allowlist")

    def test_concat_host(self):
        self.append("a2alib/triage.py", '\nHOST = "node-2" + ".lan"\n')
        self.red("a2alib/triage.py: literal <module> BinOp.left 'node-2' is not in the allowlist",
                 "a2alib/triage.py: literal <module> BinOp.right '.lan' is not in the allowlist")

    def test_fstring_path(self):
        self.append("a2alib/state.py", '\ndef where(name):\n    return f"/home/{name}/state"\n')
        self.red("a2alib/state.py: literal where JoinedStr.values '/home/' is not in the allowlist",
                 "a2alib/state.py: op where JoinedStr is not in the allowlist")

    def test_percent_and_format_with_literals(self):
        self.append("send_file.py", '\nA = "http://%s" % HOST\nB = "{}:{}".format(HOST, PORT)\n')
        self.red("send_file.py: literal <module> BinOp.left 'http://%s' is not in the allowlist",
                 "send_file.py: literal <module> Attribute.value '{}:{}' is not in the allowlist",
                 "send_file.py: call <module> <Constant>.format is not in the allowlist")

    def test_chr_codes(self):
        self.append("a2alib/text.py", "\nHOST = ''.join(map(chr, (110, 111, 100, 101)))\n")
        self.red("a2alib/text.py: literal <module> Tuple.elts 110 is not in the allowlist",
                 "a2alib/text.py: call <module> map is not in the allowlist")

    def test_bytes_and_float(self):
        self.append("a2alib/proc.py", '\nTOKEN = b"tok-0123"\nWAIT = 12.5\n')
        self.red("a2alib/proc.py: literal <module> Assign.value b'tok-0123' is not in the allowlist",
                 "a2alib/proc.py: literal <module> Assign.value 12.5 is not in the allowlist")

    def test_table(self):
        self.append("a2alib/config.py", '\nPEERS = {"lead": ("node-2.lan", 22), "lanes": ["ai:x"]}\n')
        self.red("a2alib/config.py: literal <module> Tuple.elts 'node-2.lan' is not in the allowlist",
                 "a2alib/config.py: literal <module> List.elts 'ai:x' is not in the allowlist")

    def test_dict_table(self):
        self.append("a2alib/busy.py", '\nPEERS = {"lead": "node-2.lan"}\n')
        self.red("a2alib/busy.py: literal <module> Dict.values 'node-2.lan' is not in the allowlist")

    def test_file_in_a_subdirectory(self):
        self.append("a2alib/extra/peers.py", 'PEER = "node-2"\n')
        self.red("a2alib/extra/peers.py: file is not in the allowlist",
                 "a2alib/extra/peers.py: literal <module> Assign.value 'node-2' is not in the allowlist")

    def test_comment(self):
        self.append("inbox_read.py", "\n# the lead lives on node-2.lan:22\n")
        self.red("inbox_read.py: comment <module> # the lead lives on node-2.lan:22 is not in the allowlist")

    def test_docstring(self):
        path = self.tree / "a2a_lane.py"
        path.write_text(path.read_text(encoding="utf-8").replace('"""', '"""Runs on node-2. ', 1), encoding="utf-8")
        failures = self.red()
        self.assertTrue(any(line.startswith("a2a_lane.py: literal <module> Expr.value 'Runs on node-2. ")
                            and line.endswith(" is not in the allowlist") for line in failures), failures)

    def test_non_python_file(self):
        self.append("bin/send.sh", "ssh node-2 tmux send-keys\n")
        self.append("a2alib/peers.toml", "host = 'node-2'\n")
        self.red("bin/send.sh: file is not in the allowlist",
                 "bin/send.sh: line ssh node-2 tmux send-keys is not in the allowlist",
                 "a2alib/peers.toml: file is not in the allowlist",
                 "a2alib/peers.toml: line host = 'node-2' is not in the allowlist")

    def test_binary_file(self):
        self.append("a2alib/hosts.cpython-312.pyc", "")
        (self.tree / "a2alib/hosts.cpython-312.pyc").write_bytes(b"\xff\xfe\x00node")
        self.red("a2alib/hosts.cpython-312.pyc: file is not UTF-8 text",
                 "a2alib/hosts.cpython-312.pyc: file is not in the allowlist")

    def test_removed_literal_is_stale(self):
        path = self.tree / "send_file.py"
        path.write_text(path.read_text(encoding="utf-8").replace("EXIT_BAD_FILE = 3", "EXIT_BAD_FILE = 0 + 0"),
                        encoding="utf-8")
        self.red("send_file.py: allowlisted literal <module> Assign.value 3 no longer appears; remove it")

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

    def test_os_exec_and_spawn(self):
        self.append("a2alib/proc.py", "\ndef ring(argv):\n    os.execvp(argv[0], argv)\n    os.spawnv(0, argv[0], argv)\n"
                                      "    os.posix_spawnp(argv[0], argv, {})\n")
        self.red("a2alib/proc.py: call os.execvp in ring is never allowed",
                 "a2alib/proc.py: call os.spawnv in ring is never allowed",
                 "a2alib/proc.py: call os.posix_spawnp in ring is never allowed")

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

    # A guarded name is refused in every reference form, not only a call: rebinding, annotation, del, attribute set,
    # setattr, an alias import, and getattr or globals() by string. Every binding is a counted site besides.

    def test_rebind_a_module_attribute_to_a_spawning_call(self):
        self.append("a2alib/proc.py", "\nsubprocess.Popen = os.popen\n")
        self.red("a2alib/proc.py: reference os.popen in <module> is never allowed",
                 "a2alib/proc.py: bind <module> Assign.targets subprocess.Popen is not in the allowlist")

    def test_rebind_the_no_redirect_handler(self):
        self.append("a2alib/transport.py", "\n_NoRedirect = urllib.request.HTTPRedirectHandler\n")
        self.red_site("a2alib/transport.py: bind <module> Assign.targets _NoRedirect",
                      "a2alib/transport.py: ref <module> urllib.request.HTTPRedirectHandler")

    def test_pass_the_redirecting_handler_in_place(self):
        path = self.tree / "a2alib/transport.py"
        source = path.read_text(encoding="utf-8")
        self.assertEqual(source.count("_NoRedirect,"), 1)
        path.write_text(source.replace("_NoRedirect,", "urllib.request.HTTPRedirectHandler,"), encoding="utf-8")
        failures = self.red()
        self.assertTrue(any(line.startswith("a2alib/transport.py: ref ")
                            and " urllib.request.HTTPRedirectHandler " in line for line in failures), failures)

    def test_redefine_the_no_redirect_handler(self):
        self.append("a2alib/transport.py", "\nclass _NoRedirect(urllib.request.HTTPRedirectHandler):\n    pass\n")
        self.red_site("a2alib/transport.py: def <module> ClassDef _NoRedirect")

    def test_annotation_names_a_spawning_call(self):
        self.append("a2alib/config.py", "\nX: os.system\n")
        self.red("a2alib/config.py: reference os.system in <module> is never allowed",
                 "a2alib/config.py: bind <module> AnnAssign.target X is not in the allowlist")

    def test_delete_the_no_redirect_handler(self):
        self.append("a2alib/transport.py", "\ndel _NoRedirect\n")
        self.red("a2alib/transport.py: bind <module> Delete.targets _NoRedirect is not in the allowlist")

    def test_setattr_form(self):
        self.append("a2alib/proc.py", "\nsetattr(subprocess, 'Popen', os.popen)\n")
        self.red("a2alib/proc.py: reference setattr in <module> is never allowed",
                 "a2alib/proc.py: reference os.popen in <module> is never allowed")

    def test_getattr_by_string(self):
        self.append("a2alib/proc.py", "\nRUN = getattr(os, 'system')\n")
        self.red("a2alib/proc.py: name 'system' by string in <module> is never allowed")

    def test_globals_by_string(self):
        self.append("a2alib/triage.py", "\nJUDGE = globals()['__builtins__']['eval']\n")
        self.red("a2alib/triage.py: reference globals in <module> is never allowed",
                 "a2alib/triage.py: name '__builtins__' by string in <module> is never allowed",
                 "a2alib/triage.py: name 'eval' by string in <module> is never allowed")

    def test_alias_import_of_os(self):
        self.append("a2alib/proc.py", "\nimport os as o\n\ndef ring(cmd):\n    return o.popen(cmd)\n")
        self.red("a2alib/proc.py: reference os.popen in ring is never allowed")

    def test_from_import_of_a_spawning_call(self):
        self.append("deliver.py", "\nfrom os import system as run\nfrom posix import execv\n")
        self.red("deliver.py: import os.system in <module> is never allowed",
                 "deliver.py: import os.execv in <module> is never allowed")

    def test_builtins_module(self):
        self.append("a2alib/busy.py", "\nimport builtins\nJUDGE = builtins.eval\n")
        self.red("a2alib/busy.py: reference eval in <module> is never allowed")

    def test_star_import(self):
        self.append("deliver.py", "\nfrom os import *\n")
        self.red("deliver.py: import * from os in <module> is never allowed")

    def test_module_dict(self):
        self.append("a2alib/proc.py", "\nRUN = os.__dict__\n")
        self.red("a2alib/proc.py: reference os.__dict__ in <module> is never allowed")

    # Files: the tracked set (git ls-files), never a path-shaped skip. Tracked bytecode or a native file is a finding
    # even under an ignored cache directory, because a force-added file is still tracked, shipped and loaded.

    def test_force_added_bytecode(self):
        (self.root / ".gitignore").write_text("__pycache__/\n", encoding="utf-8")
        cached = self.tree / "a2alib/__pycache__/held.cpython-312.pyc"
        cached.parent.mkdir(parents=True, exist_ok=True)
        py_compile.compile(str(self.tree / "a2alib/held.py"), cfile=str(cached), doraise=True,
                           invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
        self.git(self.root, "add", "-f", "--", str(cached))
        self.assertIn("a2a/a2alib/__pycache__/held.cpython-312.pyc", self.git(self.root, "ls-files"))
        self.red("a2alib/__pycache__/held.cpython-312.pyc: tracked bytecode, native or cache file is never allowed")

    def test_native_module(self):
        native = self.tree / "a2alib/_fast.cpython-312-x86_64-linux-gnu.so"
        native.write_bytes(b"\x7fELF")
        self.red("a2alib/_fast.cpython-312-x86_64-linux-gnu.so: tracked bytecode, native or cache file is never allowed")

    def test_symbolic_link(self):
        (self.tree / "a2alib/peers.toml").symlink_to(self.tree / "README.md")
        self.red("a2alib/peers.toml: symbolic link is never allowed")


if __name__ == "__main__":
    unittest.main()
