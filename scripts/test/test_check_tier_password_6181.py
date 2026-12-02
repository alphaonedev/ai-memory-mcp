#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/ci/check-tier-password.py (#6181).

The enterprise-fed tier URL carries the role password.  A password that is empty, short, or equal to (or
contained in) the user, host or database name is not a secret in practice: those components are shown on every
psql argv and in the process table.  The helper fails closed with a ``::error::`` line that names the rule and
never a value.  Stdlib only.
"""

import ast
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci/check-tier-password.py"
FIXED_MATCH = "tier password matches a public URL component; rotate it (#6181)"
GOOD = "q7Zr-Lm2_Xv9Kd4TgPw8Hn3Bs6Jc1Yf5AeUo0iRt"  # 40 chars, distinct from every component below


class TestCheckTierPassword6181(unittest.TestCase):
    def setUp(self):
        scratch = ROOT / ".local-runs" / "tmp"
        scratch.mkdir(parents=True, exist_ok=True)
        self._dir = tempfile.TemporaryDirectory(dir=scratch, prefix="tierpw-6181-")
        self.addCleanup(self._dir.cleanup)
        self.url_file = Path(self._dir.name) / "url"

    def run_check(self, url, raw=False):
        self.url_file.write_text(url if raw else url + "\n")
        self.url_file.chmod(0o600)
        return subprocess.run([sys.executable, "-I", str(SCRIPT), "--url-file", str(self.url_file)],
                              capture_output=True, text=True, check=False, env={"PATH": os.environ.get("PATH", "")})

    def assert_refused(self, url, rule, secrets=()):
        r = self.run_check(url)
        out = r.stdout + r.stderr
        self.assertEqual(r.returncode, 1, out)
        self.assertIn("::error::", out)
        if rule in ("empty", "shorter than 16"):
            self.assertIn(rule, out)
        else:
            # #6181 / security F3: a password that equals, hides in or holds a URL component gets ONE fixed message
            # that names no component (user, host, database or query), so the log never says which one matched.
            self.assertIn(FIXED_MATCH, out)
            self.assertIsNone(re.search(r"\b(?:user|host|database|query)\b", out), out)
        for secret in secrets:
            self.assertNotIn(secret, out, "the diagnostic must never print a URL value")
        return out

    def run_on(self, path):
        return subprocess.run([sys.executable, "-I", str(SCRIPT), "--url-file", str(path)],
                              capture_output=True, text=True, check=False, env={"PATH": os.environ.get("PATH", "")})

    def test_a_read_error_names_only_the_exception_class_6899(self):
        # #6899: a decode error's text names the byte value and its offset inside the credential file, and an
        # OSError's text names the path; the diagnostic carries only the exception class.
        head, tail = "Zq8LmReadErr6899", "Wv3Kd9TgPw8Hn3Bs"
        self.url_file.write_bytes(b"postgres://u:" + head.encode() + b"\xff" + tail.encode() + b"@h:5445/db\n")
        self.url_file.chmod(0o600)
        r = self.run_on(self.url_file)
        out = r.stdout + r.stderr
        self.assertEqual(r.returncode, 2, out)
        self.assertIn("cannot read the tier URL file (UnicodeDecodeError)", out)
        for needle in ("0x", "xff", "position", "codec", "utf-8", "invalid", head, tail, "postgres://"):
            self.assertNotIn(needle, out, "a read error must not print the decode detail or the file text")
        directory = Path(self._dir.name) / "a-directory-6899"
        directory.mkdir()
        for path in (directory, Path(self._dir.name) / "missing-6899"):
            with self.subTest(path=path.name):
                r = self.run_on(path)
                out = r.stdout + r.stderr
                self.assertEqual(r.returncode, 2, out)
                self.assertIn("cannot read the tier URL file (", out)
                for needle in (path.name, self._dir.name, "Errno", "No such file", "directory"):
                    self.assertNotIn(needle, out, "a read error must not print the path or the OS message")

    def test_a_random_long_distinct_password_passes(self):
        r = self.run_check(f"postgres://ai_memory:{GOOD}@127.0.0.1:5445/ai_memory_test?sslmode=disable")
        self.assertEqual((r.returncode, r.stdout.count("::error::")), (0, 0), r.stdout + r.stderr)
        self.assertNotIn(GOOD, r.stdout + r.stderr)

    def test_an_empty_or_missing_password_is_refused(self):
        for url in ("postgres://u@h:5445/db", "postgres://u:@h:5445/db", "postgres://u@h/db?password=",
                    "postgres://u:@h/db?password="):
            with self.subTest(url=url):
                self.assert_refused(url, "empty")

    def test_a_password_shorter_than_16_is_refused(self):
        self.assert_refused("postgres://u:" + "x7Qz" * 3 + "abc@h/db", "shorter than 16", ["x7Qz"])
        r = self.run_check("postgres://u:" + "x7Qz" * 4 + "@h/db")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)  # exactly 16 passes

    def test_length_counts_the_percent_decoded_password(self):
        # 16 encoded bytes ("%41" x 5 + "b") are 6 characters once decoded
        self.assert_refused("postgres://u:" + "%41" * 5 + "b@h/db", "shorter than 16")

    def test_a_password_equal_to_a_component_is_refused(self):
        long_name = "ai_memory_test_ci_user_long"
        for label, url in {
            "user": f"postgres://{long_name}:{long_name}@h:5445/db",
            "host": f"postgres://u:{long_name}@{long_name}:5445/db",
            "database": f"postgres://u:{long_name}@h:5445/{long_name}",
            "query host": f"postgres://u:{long_name}@/db?host={long_name}",
        }.items():
            with self.subTest(equal_to=label):
                self.assert_refused(url, label.split()[-1], [long_name])

    def test_a_password_contained_in_a_component_is_refused(self):
        pw = "ai_memory_test_ci_"  # 18 chars
        for label, url in {
            "user": f"postgres://{pw}role:{pw}@h:5445/db",
            "host": f"postgres://u:{pw}@db.{pw}example:5445/db",
            "database": f"postgres://u:{pw}@h:5445/{pw}run_17",
        }.items():
            with self.subTest(contained_in=label):
                self.assert_refused(url, label, [pw])

    def test_a_password_that_contains_a_long_component_is_refused(self):
        db = "ai_memory_test"  # 14 chars
        self.assert_refused(f"postgres://u:Zx9{db}Qv4Lm8Wt2Rn@h:5445/{db}", "contains the database", [db])
        # a short component can occur in a random password by chance: only components of 8+ characters count
        r = self.run_check(f"postgres://ai:{GOOD}ai@h:5445/db")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_the_contained_component_boundary_is_8_characters_6645(self):
        # MIN_CONTAINED_COMPONENT = 8: an 8-character user inside a 32-character password is refused, a 7-character
        # one passes (it can occur in a random password by chance)
        for user, refused in (("tierUs8x", True), ("tierU7x", False)):
            pw = "Kq3Vb9Wm" + user + "Hz2Ld6Rp" + "Tj5Nc1Gy"[: 16 - len(user)] + "Fs4Xa8Ye"
            self.assertGreaterEqual(len(pw), 31)
            with self.subTest(user_length=len(user)):
                if refused:
                    self.assert_refused(f"postgres://{user}:{pw}@h:5445/db", "contains the user", [user, pw])
                else:
                    r = self.run_check(f"postgres://{user}:{pw}@h:5445/db")
                    self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_percent_encoded_components_are_compared_decoded(self):
        pw = "ai_memory_test_ci_"
        enc = "".join(f"%{ord(c):02X}" for c in pw)
        self.assert_refused(f"postgres://u:{enc}@h:5445/{pw}", "database")
        self.assert_refused(f"postgres://u:{pw}@h:5445/{enc}", "database")

    def test_the_password_query_form_is_checked_too(self):
        pw = "ai_memory_test_ci_"
        self.assert_refused(f"postgres://u@h:5445/{pw}?password={pw}", "database")
        r = self.run_check(f"postgres://u@h:5445/db?password={GOOD}")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_query_keys_that_name_a_component_are_checked_6640(self):
        # libpq reads user=, dbname=, hostaddr= (and every other key) from the query string; #6181 says the
        # password may match NO URL component, so a password equal to or contained in any query value is refused
        long_name = "ai_memory_test_ci_user_long"
        for key, rule in (("user", "user"), ("dbname", "database"), ("hostaddr", "host"), ("host", "host"),
                          ("application_name", "query"), ("options", "query"), ("%75ser", "user")):
            with self.subTest(equal_to=key):
                self.assert_refused(f"postgres://u:{long_name}@h:5445/db?{key}={long_name}", rule, [long_name])
            with self.subTest(contained_in=key):
                self.assert_refused(f"postgres://u:{long_name}@h:5445/db?sslmode=disable&{key}=x{long_name}y",
                                    rule, [long_name])
        # a long query value inside the password is refused too, and an unrelated query value still passes
        self.assert_refused(f"postgres://u:Zx9{long_name}Qv4@h:5445/db?dbname={long_name}", "contains the database",
                            [long_name])
        r = self.run_check(f"postgres://u:{GOOD}@h:5445/db?user=ai_memory&dbname=ai_memory_test&sslmode=disable")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_every_host_of_a_multi_host_url_is_checked_6872(self):
        # #6872: libpq URIs carry a comma-separated host list (`h1:5445,h2:5446`, `?host=h1,h2`), and every entry is
        # on psql argv.  A password that contains any one host of 8+ characters is refused, as for a single host.
        host = "replicahost27"
        pw = "Zq8Lm" + host + "Wv3Kd9Tg"
        for url in (f"postgres://u:{pw}@h1:5445,{host}:5446/db",
                    f"postgres://u:{pw}@{host},h1/db",
                    f"postgres://u:{pw}@[::1]:5445,{host}:5446/db",
                    f"postgres://u:{pw}@h1:5445,[::1]:5446,{host}/db",
                    f"postgres://u:{pw}@h1/db?host=h1,{host}",
                    f"postgres://u:{pw}@/db?hostaddr=192.0.2.1,{host}"):
            with self.subTest(url=url.split("@", 1)[1]):
                self.assert_refused(url, "contains the host component", [pw, host])
        # control: the same rule for a single host, and a distinct password with a host list still passes
        self.assert_refused(f"postgres://u:{pw}@{host}:5445/db", "contains the host component", [pw, host])
        for url in (f"postgres://u:{GOOD}@h1:5445,h2:5446/db", f"postgres://u:{GOOD}@[::1]:5445,{host}/db?host=a,b"):
            with self.subTest(passes=url.split("@", 1)[1]):
                r = self.run_check(url)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_a_bracketed_ipv6_host_is_checked_without_its_brackets_6872(self):
        # #6872: libpq reads `[2001:db8:ab::17]:5445` as host `2001:db8:ab::17`.  A password that contains that
        # address (8+ characters) is refused whether the entry is alone, first or later in a host list; keeping the
        # brackets or the port on the entry would let the bare address through.
        host = "2001:db8:ab::17"
        pw = "Zq8Lm" + host + "Wv3Kd9Tg"
        for url in (f"postgres://u:{pw}@[{host}]:5445/db",
                    f"postgres://u:{pw}@[{host}]:5445,h1:5446/db",
                    f"postgres://u:{pw}@h1:5445,[{host}]:5446/db",
                    f"postgres://u:{pw}@h1,[{host}]/db"):
            with self.subTest(url=url.split("@", 1)[1]):
                self.assert_refused(url, "contains the host component", [pw, host])

    def test_no_value_is_ever_printed(self):
        user, db, pw = "tierroleXq93", "tierdbXq93zw", "tierpwXq93"
        for url in (f"postgres://{user}:{pw}@h:5445/{db}",  # short
                    f"postgres://{user}:{db}{db}@h:5445/{db}",  # contained
                    f"postgres://{user}:@h:5445/{db}"):  # empty
            r = self.run_check(url)
            self.assertEqual(r.returncode, 1)
            for value in (user, db, pw):
                self.assertNotIn(value, r.stdout + r.stderr)

    def test_a_missing_or_malformed_url_file_fails_closed(self):
        r = self.run_on(Path(str(self.url_file) + ".absent"))
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("::error::", r.stdout + r.stderr)
        for bad in ("not-a-url", "host=h dbname=d password=" + GOOD, "", "postgres://u:" + GOOD + "@h/db\nsecond"):
            with self.subTest(bad=bad[:16]):
                r = self.run_check(bad, raw=True)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn("::error::", r.stdout + r.stderr)
                self.assertNotIn(GOOD, r.stdout + r.stderr)

    def test_a_group_or_world_accessible_url_file_is_refused_6180(self):
        # #6180: the tier URL file holds the credential at rest; any group or other permission bit refuses it, with
        # the path and the octal mode named and no file text.  Run on a file whose password would pass every rule.
        url = f"postgres://u:{GOOD}@h:5445/db"
        for mode in (0o644, 0o640, 0o604, 0o660, 0o666, 0o610, 0o601):
            with self.subTest(mode=oct(mode)):
                self.url_file.write_text(url + "\n")
                self.url_file.chmod(mode)
                r = self.run_on(self.url_file)
                out = r.stdout + r.stderr
                self.assertEqual(r.returncode, 2, out)
                self.assertIn(str(self.url_file), out)
                self.assertIn(format(mode, "04o"), out)
                for needle in (GOOD, "postgres://", "h:5445"):
                    self.assertNotIn(needle, out, "a mode refusal must not print the file text")
        for mode in (0o600, 0o400):
            with self.subTest(mode=oct(mode)):
                self.url_file.write_text(url + "\n")
                self.url_file.chmod(mode)
                r = self.run_on(self.url_file)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def _mutant(self, old, new):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertEqual(source.count(old), 1, "the mutated text moved; update the mutant")
        mutant_dir = Path(self._dir.name) / "mutant"
        mutant_dir.mkdir(exist_ok=True)
        (mutant_dir / "tier_credential.py").write_text((SCRIPT.parent / "tier_credential.py").read_text())
        path = mutant_dir / "check-tier-password.py"
        path.write_text(source.replace(old, new))
        return path

    def _verdicts(self, script):
        """Exit codes for a 31-char password holding an 8- and a 7-character user, and a 15- and a 16-char one."""
        codes = {}
        for user in ("tierUs8x", "tierU7x"):
            pw = "Kq3Vb9Wm" + user + "Hz2Ld6Rp" + "Tj5Nc1Gy"[: 16 - len(user)] + "Fs4Xa8Ye"
            self.url_file.write_text(f"postgres://{user}:{pw}@h:5445/db\n")
            self.url_file.chmod(0o600)
            codes[f"user{len(user)}"] = subprocess.run(
                [sys.executable, "-I", str(script), "--url-file", str(self.url_file)],
                capture_output=True, text=True, check=False).returncode
        for length in (15, 16):
            self.url_file.write_text("postgres://u:" + "x7Qz" * 4 + "@h/db\n" if length == 16
                                     else "postgres://u:" + "x7Qz" * 3 + "abc@h/db\n")
            self.url_file.chmod(0o600)
            codes[f"len{length}"] = subprocess.run(
                [sys.executable, "-I", str(script), "--url-file", str(self.url_file)],
                capture_output=True, text=True, check=False).returncode
        return codes

    def test_boundary_constants_are_pinned_and_each_mutant_is_caught_6645(self):
        # #6645 mutant C02: the contained-component boundary off by one must fail a test.  The unmutated script has
        # the pinned verdicts; every off-by-one mutant of either boundary changes at least one of them.
        tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
        constants = {node.targets[0].id: node.value.value for node in tree.body
                     if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
                     and isinstance(node.value, ast.Constant)}
        self.assertEqual((constants["MIN_CONTAINED_COMPONENT"], constants["MIN_PASSWORD_LENGTH"]), (8, 16))
        expected = {"user8": 1, "user7": 0, "len15": 1, "len16": 0}
        self.assertEqual(self._verdicts(SCRIPT), expected)
        mutants = {
            "C02 contained boundary 9": ("MIN_CONTAINED_COMPONENT = 8", "MIN_CONTAINED_COMPONENT = 9"),
            "C02 contained boundary 7": ("MIN_CONTAINED_COMPONENT = 8", "MIN_CONTAINED_COMPONENT = 7"),
            "C02 strict comparison": ("len(value) >= MIN_CONTAINED_COMPONENT", "len(value) > MIN_CONTAINED_COMPONENT"),
            "length boundary 17": ("MIN_PASSWORD_LENGTH = 16", "MIN_PASSWORD_LENGTH = 17"),
            "length boundary 15": ("MIN_PASSWORD_LENGTH = 16", "MIN_PASSWORD_LENGTH = 15"),
            "length strict": ("len(password) < MIN_PASSWORD_LENGTH", "len(password) <= MIN_PASSWORD_LENGTH"),
        }
        for name, (old, new) in mutants.items():
            with self.subTest(mutant=name):
                self.assertNotEqual(self._verdicts(self._mutant(old, new)), expected, f"mutant not caught: {name}")

    def test_the_diagnostics_are_fixed_sentences_never_built_from_a_value_7971(self):
        # #7971 (CodeQL py/clear-text-logging-sensitive-data): every print() argument is a string constant, an
        # f-string whose interpolations are fixed names, or a name bound from fixed sentences; none may interpolate
        # a variable that holds URL text.  The behavioural half is test_no_value_is_ever_printed.
        tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
        allowed = {
            "refusal", "credential", "exc", "found", "describe", "code", "kind", "sentences",
            # #9365 canonical workflow_annotation loader names (pinned by LoaderShape; never hold URL/password text)
            "wa", "WA_PROG", "wa_cause", "WA_ERROR_TO_STDERR", "sys",
        }
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "print":
                for part in ast.walk(node):
                    if isinstance(part, ast.Name) and part.id not in {"print", "join"} | allowed:
                        self.fail(f"print() at line {node.lineno} interpolates {part.id!r}")
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertNotRegex(source, r"\{url\}|\{password\}|str\(exc\)")
        # One type(exc).__name__ is permitted in the canonical #9365 loader (runs before any URL file is read).
        self.assertEqual(source.count("type(exc).__name__"), 1, "only the #9365 loader may read type(exc).__name__")


if __name__ == "__main__":
    sys.exit(unittest.main())
