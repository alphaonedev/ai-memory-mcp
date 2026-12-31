"""Tests for workspace-aware Cargo-DAG impact selector v2 (Phase 3C prep).

Zero Cargo invocations, zero /tmp writes: all fixtures live under the repo's
`.local-runs/impact-tests/` (or `$TMPDIR` when set) and use the pure-Python
`tomllib` backend alongside synthetic `cargo metadata` JSON.
"""
import importlib.util
import json
import sqlite3
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.append(str(Path(__file__).resolve().parent))  # by-path runs (#9705)

import impact_fixture as fx
from impact import build_index, common, select

SCRIPTS_CI = Path(__file__).resolve().parents[1]
SRC_DIR = "src"
BUILD_SCRIPT = fx.IMPACT_DIR / "build_index.py"
SELECT_SCRIPT = fx.IMPACT_DIR / "select.py"


def _load_test_impact():
    spec = importlib.util.spec_from_file_location("test_impact", SCRIPTS_CI / "test_impact.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


test_impact = _load_test_impact()

CELL_CRATES_13 = [
    "ai-memory-core",
    "ai-memory-security",
    "ai-memory-sal",
    "ai-memory-store-sqlite",
    "ai-memory-store-postgres",
    "ai-memory-federation",
    "ai-memory-engine",
]

# Full 13-crate + workspace-hack synthetic DAG matching Blueprint §3.1.
WORKSPACE_13_DEPS = {
    "ai-memory-workspace-hack": [],
    "ai-memory-core": [],
    "ai-memory-security": ["ai-memory-core"],
    "ai-memory-sal": ["ai-memory-core", "ai-memory-security"],
    "ai-memory-ml": ["ai-memory-core", "ai-memory-security"],
    "ai-memory-store-sqlite": ["ai-memory-core", "ai-memory-security", "ai-memory-sal", "ai-memory-ml"],
    "ai-memory-store-postgres": ["ai-memory-core", "ai-memory-security", "ai-memory-sal", "ai-memory-ml"],
    "ai-memory-engine": ["ai-memory-core", "ai-memory-security", "ai-memory-sal", "ai-memory-ml"],
    "ai-memory-a2a": ["ai-memory-core", "ai-memory-security", "ai-memory-sal", "ai-memory-engine"],
    "ai-memory-federation": ["ai-memory-core", "ai-memory-security", "ai-memory-sal", "ai-memory-engine"],
    "ai-memory-mcp": [
        "ai-memory-core", "ai-memory-security", "ai-memory-sal",
        "ai-memory-engine", "ai-memory-a2a", "ai-memory-federation",
        "ai-memory-store-sqlite", "ai-memory-store-postgres",
    ],
    "ai-memory-http": [
        "ai-memory-core", "ai-memory-security", "ai-memory-sal",
        "ai-memory-engine", "ai-memory-a2a", "ai-memory-federation",
        "ai-memory-store-sqlite", "ai-memory-store-postgres",
    ],
    "ai-memory-ffi": [
        "ai-memory-core", "ai-memory-security", "ai-memory-sal",
        "ai-memory-ml", "ai-memory-store-sqlite", "ai-memory-engine",
    ],
    "ai-memory": [
        "ai-memory-core", "ai-memory-security", "ai-memory-sal", "ai-memory-ml",
        "ai-memory-store-sqlite", "ai-memory-store-postgres",
        "ai-memory-engine", "ai-memory-a2a", "ai-memory-federation",
        "ai-memory-mcp", "ai-memory-http",
    ],
}


def _make_13_crate_workspace(repo: Path, include_hack_edges: bool = True) -> dict:
    """Create a 13-crate + workspace-hack repo on disk and return matching metadata."""
    member_paths = [
        "crates/%s" % name for name in sorted(WORKSPACE_13_DEPS) if name != "ai-memory"
    ]
    ws_toml = (
        "[workspace]\n"
        'resolver = "3"\n'
        "members = [\n"
        + "".join('    "%s",\n' % p for p in member_paths)
        + '    ".",\n'
        "]\n\n"
        "[package]\n"
        'name = "ai-memory"\n'
        'version = "1.0.2"\n'
        'edition = "2024"\n\n'
        "[dependencies]\n"
        + "".join(
            '%s = { path = "crates/%s" }\n' % (dep, dep)
            for dep in WORKSPACE_13_DEPS["ai-memory"]
        )
    )
    if include_hack_edges:
        ws_toml += 'ai-memory-workspace-hack = { path = "crates/ai-memory-workspace-hack" }\n'

    files = {"Cargo.toml": ws_toml}
    src_dir = "src"
    files["%s/main.rs" % src_dir] = "fn main() {}\n"
    files["tests/root_it.rs"] = "// root test\n"

    packages = []
    for name, deps in sorted(WORKSPACE_13_DEPS.items()):
        is_root = name == "ai-memory"
        crate_dir = repo if is_root else repo / "crates" / name
        rel_prefix = "" if is_root else "crates/%s/" % name
        if not is_root:
            dep_lines = [
                '%s = { path = "../%s" }\n' % (dep, dep) for dep in deps
            ]
            if include_hack_edges and name != "ai-memory-workspace-hack":
                dep_lines.append(
                    'ai-memory-workspace-hack = { path = "../ai-memory-workspace-hack" }\n'
                )
            files["%sCargo.toml" % rel_prefix] = (
                "[package]\n"
                'name = "%s"\n'
                'version = "1.0.2"\n'
                'edition = "2024"\n\n'
                "[dependencies]\n"
                % name
                + "".join(dep_lines)
            )
            files["%s%s/lib.rs" % (rel_prefix, src_dir)] = "// %s\n" % name
            files["%stests/it_%s.rs" % (rel_prefix, name.replace("-", "_"))] = "// test\n"

        meta_deps = [
            {
                "name": dep,
                "kind": None,
                "path": str((repo / "crates" / dep).resolve()),
            }
            for dep in deps
        ]
        if include_hack_edges and name != "ai-memory-workspace-hack":
            meta_deps.append({
                "name": "ai-memory-workspace-hack",
                "kind": None,
                "path": str((repo / "crates" / "ai-memory-workspace-hack").resolve()),
            })
        targets = (
            [
                {"name": "ai-memory", "kind": ["bin"], "src_path": str((repo / src_dir / "main.rs").resolve())},
                {"name": "root_it", "kind": ["test"], "src_path": str((repo / "tests" / "root_it.rs").resolve())},
            ]
            if is_root
            else [
                {"name": name.replace("-", "_"), "kind": ["lib"],
                 "src_path": str((crate_dir / src_dir / "lib.rs").resolve())},
                {"name": "it_%s" % name.replace("-", "_"), "kind": ["test"],
                 "src_path": str((crate_dir / "tests" / ("it_%s.rs" % name.replace("-", "_"))).resolve())},
            ]
        )
        packages.append({
            "id": "%s 1.0.2 (path+file://%s)" % (name, crate_dir.resolve()),
            "name": name,
            "manifest_path": str((crate_dir / "Cargo.toml").resolve()),
            "dependencies": meta_deps,
            "targets": targets,
        })

    fx.write_files(repo, files)
    return {
        "workspace_root": str(repo.resolve()),
        "workspace_members": [p["id"] for p in packages],
        "packages": packages,
    }


def _db_snapshot(db_path: Path) -> dict:
    con = sqlite3.connect(str(db_path))
    try:
        return {
            table: sorted(con.execute("select * from %s" % table))
            for table in ("crates", "crate_deps", "test_targets")
        }
    finally:
        con.close()


class Workspace13DagTests(unittest.TestCase):
    def setUp(self) -> None:
        self._scratch = fx.make_scratch()
        self.addCleanup(self._scratch.cleanup)
        self.tmp = Path(self._scratch.name)
        self.repo = self.tmp / "ws"
        self.repo.mkdir()
        self.meta = _make_13_crate_workspace(self.repo, include_hack_edges=True)
        self.rules_path = self.tmp / "rules.json"
        rules = json.loads(fx.RULES_JSON.read_text())
        rules["cell_crates"] = list(CELL_CRATES_13)
        rules["cell_globs"] = []
        self.rules_path.write_text(json.dumps(rules))
        self.db_toml = self.tmp / "toml.db"
        self.db_meta = self.tmp / "meta.db"
        build_index.build_index(self.repo, self.db_toml, rules_path=self.rules_path, metadata_backend="toml")
        build_index.build_index(self.repo, self.db_meta, metadata=self.meta, rules_path=self.rules_path)

    def test_toml_fallback_matches_cargo_metadata_exactly(self):
        self.assertEqual(_db_snapshot(self.db_toml), _db_snapshot(self.db_meta))

    def test_schema_version_is_v2_with_dep_kind(self):
        con = sqlite3.connect(str(self.db_toml))
        try:
            ver = con.execute("select version from schema_version").fetchone()[0]
            cols = [row[1] for row in con.execute("pragma table_info(crate_deps)")]
        finally:
            con.close()
        self.assertEqual(ver, 2)
        self.assertEqual(cols, ["crate", "dep", "kind"])

    def test_l0_core_fans_out_to_all_non_hack_crates(self):
        out = select.compute_selection(self.db_toml, ["crates/ai-memory-core/src/lib.rs"])
        expected = sorted(name for name in WORKSPACE_13_DEPS if name != "ai-memory-workspace-hack")
        self.assertEqual(out["crates"], expected)
        self.assertEqual(out["prod_crates"], expected)
        self.assertIn("cells", out["jobs"])
        self.assertEqual(out["cargo_pkg_args"], " ".join("-p %s" % c for c in expected))
        self.assertEqual(out["nextest_filter"], " | ".join("package(%s)" % c for c in expected))

    def test_leaf_ffi_stays_narrow_and_skips_cells(self):
        out = select.compute_selection(self.db_toml, ["crates/ai-memory-ffi/src/lib.rs"])
        self.assertFalse(out["all"])
        self.assertEqual(out["crates"], ["ai-memory-ffi"])
        self.assertEqual(out["prod_crates"], ["ai-memory-ffi"])
        self.assertNotIn("cells", out["jobs"])
        self.assertEqual(out["cargo_pkg_args"], "-p ai-memory-ffi")
        self.assertEqual(out["nextest_filter"], "package(ai-memory-ffi)")
        self.assertEqual(out["tests"], ["it_ai_memory_ffi"])

    def test_leaf_http_selects_only_http_and_root_binary(self):
        out = select.compute_selection(self.db_toml, ["crates/ai-memory-http/src/lib.rs"])
        self.assertFalse(out["all"])
        self.assertEqual(out["crates"], ["ai-memory", "ai-memory-http"])
        self.assertNotIn("cells", out["jobs"])
        self.assertEqual(out["cargo_pkg_args"], "-p ai-memory -p ai-memory-http")
        self.assertEqual(out["nextest_filter"], "package(ai-memory) | package(ai-memory-http)")

    def test_workspace_hack_excluded_from_reverse_closure_and_rule_forces_all(self):
        # Even if queried directly via reverse_closure, hack never fans out.
        edges = [
            ("ai-memory-http", "ai-memory-workspace-hack", "normal"),
            ("ai-memory-ffi", "ai-memory-workspace-hack", "normal"),
        ]
        self.assertEqual(
            select.reverse_closure({"ai-memory-workspace-hack"}, edges),
            {"ai-memory-workspace-hack"},
        )
        # Shipped rules.json forces ALL when the hack crate itself changes.
        out = select.compute_selection(self.db_toml, ["crates/ai-memory-workspace-hack/src/lib.rs"])
        self.assertTrue(out["all"])
        self.assertEqual(out["cargo_pkg_args"], "--workspace")
        self.assertEqual(out["nextest_filter"], "")

    def test_member_manifest_scopes_while_root_manifest_forces_all(self):
        leaf = select.compute_selection(self.db_toml, ["crates/ai-memory-ffi/Cargo.toml"])
        self.assertFalse(leaf["all"])
        self.assertEqual(leaf["crates"], ["ai-memory-ffi"])
        self.assertEqual(leaf["cargo_pkg_args"], "-p ai-memory-ffi")

        root = select.compute_selection(self.db_toml, ["Cargo.toml"])
        self.assertTrue(root["all"])
        self.assertEqual(root["cargo_pkg_args"], "--workspace")
        self.assertEqual(root["nextest_filter"], "")

        for path in (
            "crates/ai-memory-workspace-hack/Cargo.toml",
            "crates/ai-memory-workspace-hack/README.md",
            "scripts/xtask/Cargo.toml",
            "docs/examples/Cargo.toml",
            "crates/a/b/Cargo.toml",
        ):
            with self.subTest(path=path):
                res = select.compute_selection(self.db_toml, [path])
                self.assertTrue(res["all"], res)
                self.assertEqual(res["cargo_pkg_args"], "--workspace")
                self.assertEqual(res["nextest_filter"], "")

    def test_unowned_rust_path_fails_closed_to_workspace_args(self):
        out = select.compute_selection(self.db_toml, ["crates/nonexistent/src/lib.rs"])
        self.assertEqual(out["cargo_pkg_args"], "--workspace")
        self.assertEqual(out["nextest_filter"], "")
        self.assertEqual(len(out["crates"]), len(WORKSPACE_13_DEPS))


class DependencyKindAndAliasTests(unittest.TestCase):
    def setUp(self) -> None:
        self._scratch = fx.make_scratch()
        self.addCleanup(self._scratch.cleanup)
        self.tmp = Path(self._scratch.name)
        self.repo = self.tmp / "ws"
        self.repo.mkdir()

    def _build(self, files: dict) -> Path:
        fx.write_files(self.repo, files)
        db = self.tmp / "index.db"
        build_index.build_index(self.repo, db, metadata_backend="toml")
        return db

    def test_normal_build_dev_closures_and_valid_dev_cycle(self):
        files = {
            "Cargo.toml": (
                "[workspace]\n"
                'members = ["crates/*"]\n'
                "[workspace.dependencies]\n"
                'core_ws = { package = "core", path = "crates/core" }\n'
            ),
            "crates/core/Cargo.toml": (
                '[package]\nname = "core"\nversion = "0.1.0"\n'
                "[dev-dependencies]\n"
                'store = { path = "../store" }\n'
            ),
            "crates/core/src/lib.rs": "// core\n",
            "crates/buildkit/Cargo.toml": (
                '[package]\nname = "buildkit"\nversion = "0.1.0"\n'
                "[build-dependencies]\n"
                'core = { path = "../core" }\n'
            ),
            "crates/buildkit/src/lib.rs": "// buildkit\n",
            "crates/store/Cargo.toml": (
                '[package]\nname = "store"\nversion = "0.1.0"\n'
                "[dependencies]\n"
                'core_alias = { package = "core", path = "../core" }\n'
            ),
            "crates/store/src/lib.rs": "// store\n",
            "crates/tester/Cargo.toml": (
                '[package]\nname = "tester"\nversion = "0.1.0"\n'
                "[dev-dependencies]\n"
                'store = { path = "../store" }\n'
            ),
            "crates/tester/src/lib.rs": "// tester\n",
            "crates/tester_user/Cargo.toml": (
                '[package]\nname = "tester_user"\nversion = "0.1.0"\n'
                "[dev-dependencies]\n"
                'tester = { path = "../tester" }\n'
            ),
            "crates/tester_user/src/lib.rs": "// tester_user\n",
        }
        # Also verify workspace-dep inheritance works alongside aliases.
        files["crates/ws_consumer/Cargo.toml"] = (
            '[package]\nname = "ws_consumer"\nversion = "0.1.0"\n'
            "[dependencies]\n"
            "core_ws = { workspace = true }\n"
        )
        files["crates/ws_consumer/src/lib.rs"] = "// ws_consumer\n"

        db = self._build(files)
        con = sqlite3.connect(str(db))
        try:
            edges = set(con.execute("select crate, dep, kind from crate_deps"))
        finally:
            con.close()
        self.assertIn(("buildkit", "core", "build"), edges)
        self.assertIn(("store", "core", "normal"), edges)
        self.assertIn(("ws_consumer", "core", "normal"), edges)
        self.assertIn(("core", "store", "dev"), edges)
        self.assertIn(("tester", "store", "dev"), edges)
        self.assertIn(("tester_user", "tester", "dev"), edges)

        # Changing core hits buildkit (build), store (normal), ws_consumer (normal)
        # in prod_closure, plus tester (direct dev dep of store) in test_closure,
        # WITHOUT cascading recursively to tester_user!
        out = select.compute_selection(db, ["crates/core/src/lib.rs"])
        self.assertEqual(out["prod_crates"], ["buildkit", "core", "store", "ws_consumer"])
        self.assertEqual(out["crates"], ["buildkit", "core", "store", "tester", "ws_consumer"])
        self.assertNotIn("tester_user", out["crates"])


class PerCrateIncludeScanTests(unittest.TestCase):
    def setUp(self) -> None:
        self._scratch = fx.make_scratch()
        self.addCleanup(self._scratch.cleanup)
        self.tmp = Path(self._scratch.name)
        self.repo = self.tmp / "ws"
        self.repo.mkdir()

    def test_manifest_dir_resolves_per_crate(self):
        fx.write_files(self.repo, {
            "crates/alpha/tests/api.rs": (
                'const DATA: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/a.md"));\n'
            ),
            "crates/alpha/fixtures/a.md": "alpha fixture\n",
            "crates/beta/src/lib.rs": 'const B: &str = include_str!("../README.md");\n',
            "crates/beta/README.md": "beta readme\n",
            "crates/gamma/benches/bench.rs": 'const G: &str = include_str!("../data/g.txt");\n',
            "crates/gamma/data/g.txt": "gamma bench data\n",
        })
        files, unresolved = build_index.scan_includes(
            self.repo,
            crate_roots={
                "alpha": "crates/alpha",
                "beta": "crates/beta",
                "gamma": "crates/gamma",
            },
        )
        self.assertEqual(unresolved, [])
        self.assertIn("crates/alpha/fixtures/a.md", files)
        self.assertIn("crates/beta/README.md", files)
        self.assertIn("crates/gamma/data/g.txt", files)

    def test_manifest_dir_escape_is_unresolved_not_attribute_error(self):
        fx.write_files(self.repo, {
            "crates/alpha/tests/api.rs": (
                'const DATA: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../outside.md"));\n'
            ),
        })
        files, unresolved = build_index.scan_includes(self.repo, {"alpha": "crates/alpha"})
        self.assertEqual(files, set())
        self.assertEqual(len(unresolved), 1)
        self.assertIn("outside repo", unresolved[0])

    def test_member_crate_include_of_root_and_cross_crate_files(self):
        fx.write_files(self.repo, {
            "Cargo.toml": (
                "[workspace]\n"
                'members = ["crates/core", "crates/ffi", "crates/alpha", "crates/beta"]\n'
                "[package]\n"
                'name = "ai-memory"\n'
                'version = "0.1.0"\n'
                "[dependencies]\n"
                'ai-memory-core = { path = "crates/core" }\n'
            ),
            "%s/main.rs" % SRC_DIR: "fn main() {}\n",
            "PERFORMANCE.md": "perf\n",
            "docs/ffi_spec.md": "ffi spec\n",
            "migrations/sqlite/0001.sql": "SELECT 1;\n",
            "crates/core/Cargo.toml": (
                '[package]\nname = "ai-memory-core"\nversion = "0.1.0"\n'
            ),
            "crates/core/src/lib.rs": (
                'const P: &str = include_str!("../../../PERFORMANCE.md");\n'
                'const M: &str = include_str!("../../../migrations/sqlite/0001.sql");\n'
            ),
            "crates/ffi/Cargo.toml": (
                '[package]\nname = "ai-memory-ffi"\nversion = "0.1.0"\n'
                "[dependencies]\n"
                'ai-memory-core = { path = "../core" }\n'
            ),
            "crates/ffi/src/lib.rs": (
                'const F: &str = include_str!("../../../docs/ffi_spec.md");\n'
            ),
            "crates/alpha/Cargo.toml": (
                '[package]\nname = "alpha"\nversion = "0.1.0"\n'
            ),
            "crates/alpha/fixtures/a.md": "alpha\n",
            "crates/alpha/fixtures/a.txt": "alpha txt\n",
            "crates/alpha/src/lib.rs": "// alpha\n",
            "crates/beta/Cargo.toml": (
                '[package]\nname = "beta"\nversion = "0.1.0"\n'
            ),
            "crates/beta/src/lib.rs": (
                'const A: &str = include_str!("../../alpha/fixtures/a.md");\n'
                'const T: &str = include_str!("../../alpha/fixtures/a.txt");\n'
            ),
        })
        db = self.tmp / "inc.db"
        build_index.build_index(self.repo, db, metadata_backend="toml")

        perf = select.compute_selection(db, ["PERFORMANCE.md"])
        self.assertFalse(perf["all"])
        self.assertIn("rust", perf["jobs"])
        self.assertIn("docs", perf["jobs"])
        self.assertEqual(perf["crates"], ["ai-memory", "ai-memory-core", "ai-memory-ffi"])

        mig = select.compute_selection(db, ["migrations/sqlite/0001.sql"])
        self.assertFalse(mig["all"])
        self.assertIn("rust", mig["jobs"])
        self.assertIn("cells", mig["jobs"])
        self.assertEqual(mig["crates"], ["ai-memory", "ai-memory-core", "ai-memory-ffi"])

        # Root file included ONLY by leaf ffi must NOT misattribute to root binary ai-memory.
        ffi_doc = select.compute_selection(db, ["docs/ffi_spec.md"])
        self.assertFalse(ffi_doc["all"])
        self.assertEqual(ffi_doc["crates"], ["ai-memory-ffi"])
        self.assertEqual(ffi_doc["cargo_pkg_args"], "-p ai-memory-ffi")

        # Cross-crate include of a .md file matches **/*.md (docs) + include_owners (beta).
        cross_md = select.compute_selection(db, ["crates/alpha/fixtures/a.md"])
        self.assertFalse(cross_md["all"])
        self.assertEqual(cross_md["crates"], ["beta"])
        self.assertIn("rust", cross_md["jobs"])
        self.assertIn("docs", cross_md["jobs"])

        # Cross-crate include of a non-.md file matches crates/** (alpha) + include_owners (beta).
        cross_txt = select.compute_selection(db, ["crates/alpha/fixtures/a.txt"])
        self.assertFalse(cross_txt["all"])
        self.assertEqual(cross_txt["crates"], ["alpha", "beta"])

    def test_include_never_overrides_all_rule_or_hack_crate(self):
        fx.write_files(self.repo, {
            "Cargo.toml": (
                "[workspace]\n"
                'members = ["crates/ai-memory-workspace-hack", "crates/leaf"]\n'
            ),
            ".github/workflows/release.yml": "name: release\n",
            "crates/ai-memory-workspace-hack/Cargo.toml": (
                '[package]\nname = "ai-memory-workspace-hack"\nversion = "0.1.0"\n'
            ),
            "crates/ai-memory-workspace-hack/README.md": "hack\n",
            "crates/ai-memory-workspace-hack/src/lib.rs": (
                'const R: &str = include_str!("../README.md");\n'
            ),
            "crates/leaf/Cargo.toml": (
                '[package]\nname = "leaf"\nversion = "0.1.0"\n'
                "[dependencies]\n"
                'ai-memory-workspace-hack = { path = "../ai-memory-workspace-hack" }\n'
            ),
            "crates/leaf/src/lib.rs": (
                'const W: &str = include_str!("../../../.github/workflows/release.yml");\n'
                'const C: &str = include_str!("../../../Cargo.toml");\n'
            ),
        })
        db = self.tmp / "all_inc.db"
        build_index.build_index(self.repo, db, metadata_backend="toml")
        for path in (
            ".github/workflows/release.yml",
            "Cargo.toml",
            "crates/ai-memory-workspace-hack/README.md",
        ):
            with self.subTest(path=path):
                out = select.compute_selection(db, [path])
                self.assertTrue(out["all"], out)
                self.assertEqual(out["cargo_pkg_args"], "--workspace")
                self.assertEqual(out["nextest_filter"], "")

        # Even if a custom rules.json drops priority 8, seeding workspace-hack forces ALL.
        custom_rules = json.loads(fx.RULES_JSON.read_text())
        custom_rules["rules"] = [
            r for r in custom_rules["rules"]
            if r["glob"] != "crates/ai-memory-workspace-hack/**"
        ]
        custom_path = self.tmp / "no_hack_all.json"
        custom_path.write_text(json.dumps(custom_rules))
        db_custom = self.tmp / "no_hack.db"
        build_index.build_index(self.repo, db_custom, rules_path=custom_path, metadata_backend="toml")
        out = select.compute_selection(db_custom, ["crates/ai-memory-workspace-hack/src/lib.rs"])
        self.assertTrue(out["all"], out)

    def test_include_without_owners_fails_closed(self):
        fx.write_files(self.repo, {
            "Cargo.toml": '[workspace]\nmembers = ["crates/a", "crates/b"]\n',
            "crates/a/Cargo.toml": '[package]\nname = "a"\nversion = "0.1.0"\n',
            "crates/a/src/lib.rs": 'const P: &str = include_str!("../../../PERF.md");\n',
            "crates/b/Cargo.toml": '[package]\nname = "b"\nversion = "0.1.0"\n',
            "crates/b/src/lib.rs": "// b\n",
            "PERF.md": "perf\n",
        })
        db = self.tmp / "no_owners.db"
        build_index.build_index(self.repo, db, metadata_backend="toml")
        con = sqlite3.connect(str(db))
        try:
            con.execute("delete from settings where key = ?", (common.INCLUDE_OWNERS_KEY,))
            con.commit()
        finally:
            con.close()
        out = select.compute_selection(db, ["PERF.md"])
        self.assertIn("rust", out["jobs"])
        self.assertEqual(out["cargo_pkg_args"], "--workspace")
        self.assertEqual(out["nextest_filter"], "")

    def test_excluded_and_escaping_symlinks_in_include_scan(self):
        outside = self.tmp / "outside_inc"
        outside.mkdir()
        (outside / "src").mkdir()
        (outside / "src" / "lib.rs").write_text('const S: &str = include_str!(SECRET_ENV_VALUE);\n')
        fx.write_files(self.repo, {
            "Cargo.toml": '[workspace]\nmembers = ["crates/real"]\nexclude = ["crates/ext"]\n',
            "crates/real/Cargo.toml": '[package]\nname = "real"\nversion = "0.1.0"\n',
            "crates/real/src/lib.rs": "// ok\n",
        })
        (self.repo / "crates" / "ext").symlink_to(outside)
        db = self.tmp / "ext_ok.db"
        build_index.build_index(self.repo, db, metadata_backend="toml")

        # Legacy unindexed scan_includes(repo) must fail closed on escaping crates/ symlink.
        with self.assertRaisesRegex(ValueError, "escapes repository root"):
            build_index.scan_includes(self.repo)

        # Symlinked .rs file inside a scanned crate must fail closed before reading.
        (self.repo / "crates" / "real" / "src" / "leak.rs").symlink_to(outside / "src" / "lib.rs")
        with self.assertRaisesRegex(ValueError, "escapes repository root"):
            build_index.scan_includes_with_owners(self.repo, {"real": "crates/real"})

        # Symlinked subdirectory inside a scanned crate must fail closed before reading.
        (self.repo / "crates" / "real" / "src" / "leak.rs").unlink()
        (self.repo / "crates" / "real" / "src" / "sub").symlink_to(outside / "src")
        with self.assertRaisesRegex(ValueError, "escapes repository root"):
            build_index.scan_includes_with_owners(self.repo, {"real": "crates/real"})


class FailClosedAndCompatTests(unittest.TestCase):
    def setUp(self) -> None:
        self._scratch = fx.make_scratch()
        self.addCleanup(self._scratch.cleanup)
        self.tmp = Path(self._scratch.name)
        self.repo = self.tmp / "ws"
        self.repo.mkdir()

    def test_corrupt_toml_fails_closed(self):
        fx.write_files(self.repo, {"Cargo.toml": "[workspace\nbroken = )(\n"})
        with self.assertRaises(ValueError):
            build_index.parse_workspace_toml(self.repo)
        res = subprocess.run(
            [sys.executable, "-I", str(BUILD_SCRIPT), "--repo", str(self.repo),
             "--db", str(self.tmp / "bad.db"), "--metadata-backend", "toml"],
            capture_output=True, text=True,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse((self.tmp / "bad.db").exists())

    def test_missing_workspace_member_fails_closed(self):
        fx.write_files(self.repo, {
            "Cargo.toml": '[workspace]\nmembers = ["crates/missing"]\n',
        })
        with self.assertRaises(ValueError):
            build_index.parse_workspace_toml(self.repo)

    def test_empty_glob_member_fails_closed(self):
        fx.write_files(self.repo, {
            "Cargo.toml": '[workspace]\nmembers = ["crates/*"]\n',
        })
        with self.assertRaises(ValueError):
            build_index.parse_workspace_toml(self.repo)

    def test_duplicate_package_name_fails_closed(self):
        fx.write_files(self.repo, {
            "Cargo.toml": '[workspace]\nmembers = ["crates/a", "crates/b"]\n',
            "crates/a/Cargo.toml": '[package]\nname = "dup"\nversion = "0.1.0"\n',
            "crates/b/Cargo.toml": '[package]\nname = "dup"\nversion = "0.1.0"\n',
        })
        with self.assertRaises(ValueError):
            build_index.parse_workspace_toml(self.repo)

    def test_cyclic_normal_deps_fail_closed(self):
        fx.write_files(self.repo, {
            "Cargo.toml": '[workspace]\nmembers = ["crates/*"]\n',
            "crates/a/Cargo.toml": (
                '[package]\nname = "a"\nversion = "0.1.0"\n'
                '[dependencies]\nb = { path = "../b" }\n'
            ),
            "crates/b/Cargo.toml": (
                '[package]\nname = "b"\nversion = "0.1.0"\n'
                '[dependencies]\na = { path = "../a" }\n'
            ),
        })
        db = self.tmp / "cycle.db"
        with self.assertRaisesRegex(ValueError, "cyclic workspace dependency"):
            build_index.build_index(self.repo, db, metadata_backend="toml")
        self.assertFalse(db.exists())

    def test_symlink_escape_member_fails_closed(self):
        outside = self.tmp / "outside_crate"
        outside.mkdir()
        (outside / "Cargo.toml").write_text('[package]\nname = "esc"\nversion = "0.1.0"\n')
        (self.repo / "crates").mkdir()
        (self.repo / "crates" / "esc").symlink_to(outside)
        fx.write_files(self.repo, {"Cargo.toml": '[workspace]\nmembers = ["crates/*"]\n'})
        with self.assertRaisesRegex(ValueError, "escapes repository root"):
            build_index.parse_workspace_toml(self.repo)

    def test_cargo_metadata_nonzero_exit_does_not_fallback(self):
        fx.write_files(self.repo, {
            "Cargo.toml": '[package]\nname = "solo"\nversion = "0.1.0"\n',
        })
        with mock.patch.object(
            build_index, "run_cargo_metadata", side_effect=RuntimeError("cargo metadata failed")
        ):
            with self.assertRaises(RuntimeError):
                build_index.load_metadata(self.repo, None, backend="auto")

    def test_missing_cargo_falls_back_to_toml_in_auto_mode(self):
        fx.write_files(self.repo, {
            "Cargo.toml": '[package]\nname = "solo"\nversion = "0.1.0"\n',
        })
        with mock.patch.object(
            build_index, "run_cargo_metadata", side_effect=FileNotFoundError("cargo")
        ):
            got = build_index.load_metadata(self.repo, None, backend="auto")
        self.assertEqual([p["name"] for p in got["packages"]], ["solo"])

    def test_unknown_schema_version_fails_closed(self):
        db = self.tmp / "badver.db"
        con = common.open_db(db)
        con.execute("insert into schema_version values (99)")
        con.commit()
        con.close()
        with self.assertRaisesRegex(ValueError, "schema version mismatch"):
            common.open_existing_db(db)

    def test_v1_index_readable_and_upgradeable(self):
        db = self.tmp / "v1.db"
        con = sqlite3.connect(str(db))
        con.executescript("""
            create table schema_version (version integer not null);
            insert into schema_version values (1);
            create table settings (key text primary key, value text not null);
            create table crates (name text primary key, manifest_path text not null, src_root text not null);
            create table crate_deps (crate text not null, dep text not null, primary key (crate, dep));
            create table test_targets (name text not null, kind text not null, crate text not null,
                path text not null, primary key (name, kind, crate));
            create table path_rules (priority integer not null, glob text not null, job_key text not null);
            create table history (target text primary key, duration_s real, last_result text,
                flaky_count integer not null default 0, updated_at integer not null);
            create table file_symbols (file_path text not null, symbol_id text not null, name text, kind text);
            create table symbol_edges (src_file text not null, dst_file text not null, kind text);
        """)
        rules = json.loads(fx.RULES_JSON.read_text())
        for key in common.SETTING_KEYS:
            con.execute("insert into settings values (?,?)", (key, json.dumps(rules[key])))
        con.execute("insert into settings values (?,?)", (common.INCLUDE_FILES_KEY, "[]"))
        con.execute("insert into settings values (?,?)", (common.INCLUDE_UNRESOLVED_KEY, "[]"))
        for rule in rules["rules"]:
            for job in rule["jobs"]:
                con.execute("insert into path_rules values (?,?,?)", (rule["priority"], rule["glob"], job))
        con.execute("insert into crates values ('core', 'crates/core/Cargo.toml', 'crates/core')")
        con.execute("insert into crates values ('app', 'crates/app/Cargo.toml', 'crates/app')")
        con.execute("insert into crate_deps values ('app', 'core')")
        con.commit()
        con.close()

        out = select.compute_selection(db, ["crates/core/src/lib.rs"])
        self.assertEqual(out["crates"], ["app", "core"])
        self.assertEqual(out["cargo_pkg_args"], "-p app -p core")

        # Refreshing the cached v1 DB upgrades crate_deps cleanly to v2.
        fx.write_files(self.repo, {
            "Cargo.toml": '[workspace]\nmembers = ["crates/core", "crates/app"]\n',
            "crates/core/Cargo.toml": '[package]\nname = "core"\nversion = "0.1.0"\n',
            "crates/app/Cargo.toml": (
                '[package]\nname = "app"\nversion = "0.1.0"\n'
                '[dependencies]\ncore = { path = "../core" }\n'
            ),
        })
        build_index.build_index(self.repo, db, metadata_backend="toml")
        con = sqlite3.connect(str(db))
        try:
            self.assertEqual(con.execute("select version from schema_version").fetchone()[0], 2)
            self.assertEqual(
                set(con.execute("select crate, dep, kind from crate_deps")),
                {("app", "core", "normal")},
            )
        finally:
            con.close()

    def test_single_crate_live_repo_toml_parse(self):
        meta = build_index.parse_workspace_toml(fx.REPO_ROOT)
        self.assertEqual(
            [p["name"] for p in meta["packages"]],
            ["ai-memory", "ai-memory-a2a", "ai-memory-a2a-grpc", "ai-memory-mcp-core", "ai-memory-engine", "ai-memory-federation", "ai-memory-ffi", "ai-memory-http", "ai-memory-mcp", "ai-memory-ml", "ai-memory-sal", "ai-memory-security", "ai-memory-store-postgres", "ai-memory-store-sqlite", "ai-memory-test-support"],
        )
        self.assertGreater(len(meta["packages"][0]["targets"]), 0)

    def test_github_output_emits_additive_cargo_and_nextest_keys(self):
        fx.write_files(self.repo, {
            "Cargo.toml": '[workspace]\nmembers = ["crates/core", "crates/leaf"]\n',
            "crates/core/Cargo.toml": '[package]\nname = "core"\nversion = "0.1.0"\n',
            "crates/core/src/lib.rs": "// core\n",
            "crates/leaf/Cargo.toml": '[package]\nname = "leaf"\nversion = "0.1.0"\n',
            "crates/leaf/src/lib.rs": "// leaf\n",
        })
        fx.git(self.repo, "init", "-q", "-b", "main")
        fx.git(self.repo, "add", "-A")
        fx.git(self.repo, "commit", "-q", "-m", "base")
        base = fx.git(self.repo, "rev-parse", "HEAD")
        head = fx.commit_change(self.repo, {"crates/leaf/src/lib.rs": "// changed\n"})
        db = self.tmp / "gh.db"
        out = self.tmp / "out.json"
        gh = self.tmp / "gh.txt"
        build_index.build_index(self.repo, db, metadata_backend="toml")
        res = subprocess.run(
            [sys.executable, "-I", str(SELECT_SCRIPT), "--db", str(db),
             "--repo", str(self.repo), "--base", base, "--head", head,
             "--out", str(out), "--github-output", str(gh)],
            capture_output=True, text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = gh.read_text().splitlines()
        keys = [ln.split("=", 1)[0] for ln in lines]
        self.assertEqual(keys[:3], ["jobs", "all", "crates"])
        self.assertEqual(keys[3:], sorted(keys[3:]))
        values = dict(ln.split("=", 1) for ln in lines)
        self.assertEqual(values["cargo_pkg_args"], "-p leaf")
        self.assertEqual(values["nextest_filter"], "package(leaf)")

    def test_invalid_crate_names_rejected_everywhere(self):
        bad_names = [
            "-flag",
            "bad --all-features) | all()",
            "leaf) & none() --no-run",
            "foo$(id)",
            "has space",
            "",
            "a" * 65,
            "1digit",
        ]
        for bad in bad_names:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    common.validate_crate_name(bad)
                with self.assertRaises(ValueError):
                    select.format_cargo_pkg_args([bad], False)
                with self.assertRaises(ValueError):
                    select.format_nextest_filter([bad], False)
                fx.write_files(self.repo, {
                    "Cargo.toml": '[package]\nname = %s\nversion = "0.1.0"\n' % json.dumps(bad),
                })
                with self.assertRaises(ValueError):
                    build_index.parse_workspace_toml(self.repo)
                meta = {
                    "packages": [{
                        "id": "p",
                        "name": bad,
                        "manifest_path": str((self.repo / "Cargo.toml").resolve()),
                        "dependencies": [],
                        "targets": [],
                    }],
                }
                with self.assertRaises(ValueError):
                    build_index.validate_metadata(meta, self.repo)

        # Tampered SQLite DB containing a malicious crate name must fail closed in select.main().
        fx.write_files(self.repo, {
            "Cargo.toml": '[package]\nname = "solo"\nversion = "0.1.0"\n',
            "%s/lib.rs" % SRC_DIR: "// solo\n",
        })
        fx.git(self.repo, "init", "-q", "-b", "main")
        fx.git(self.repo, "add", "-A")
        fx.git(self.repo, "commit", "-q", "-m", "base")
        base = fx.git(self.repo, "rev-parse", "HEAD")
        head = fx.commit_change(self.repo, {"%s/lib.rs" % SRC_DIR: "// changed\n"})
        db = self.tmp / "tampered.db"
        build_index.build_index(self.repo, db, metadata_backend="toml")
        con = sqlite3.connect(str(db))
        try:
            con.execute("update crates set name = ?", ("leaf) & none()",))
            con.commit()
        finally:
            con.close()
        out = self.tmp / "tampered.json"
        res = subprocess.run(
            [sys.executable, "-I", str(SELECT_SCRIPT), "--db", str(db),
             "--repo", str(self.repo), "--base", base, "--head", head, "--out", str(out)],
            capture_output=True, text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(out.read_text())
        self.assertTrue(data["all"])
        self.assertEqual(data["cargo_pkg_args"], "--workspace")
        self.assertEqual(data["nextest_filter"], "")

    def test_validate_metadata_rejects_escaping_target_and_dep_paths(self):
        fx.write_files(self.repo, {
            "Cargo.toml": '[package]\nname = "solo"\nversion = "0.1.0"\n',
            "%s/lib.rs" % SRC_DIR: "// ok\n",
        })
        manifest = str((self.repo / "Cargo.toml").resolve())
        for bad_target in (str((self.tmp / "outside.rs").resolve()), "../outside.rs"):
            with self.subTest(bad_target=bad_target):
                meta = {
                    "packages": [{
                        "id": "solo",
                        "name": "solo",
                        "manifest_path": manifest,
                        "dependencies": [],
                        "targets": [{"name": "solo", "kind": ["lib"], "src_path": bad_target}],
                    }],
                }
                with self.assertRaisesRegex(ValueError, "target src_path escapes"):
                    build_index.validate_metadata(meta, self.repo)
        for bad_dep in (str((self.tmp / "outside_dep").resolve()), "../outside_dep"):
            with self.subTest(bad_dep=bad_dep):
                meta = {
                    "packages": [{
                        "id": "solo",
                        "name": "solo",
                        "manifest_path": manifest,
                        "dependencies": [{"name": "other", "kind": None, "path": bad_dep}],
                        "targets": [],
                    }],
                }
                with self.assertRaisesRegex(ValueError, "dependency path escapes"):
                    build_index.validate_metadata(meta, self.repo)

    def test_member_glob_rejects_dotdot_empty_with_root_and_dangling_symlink(self):
        outside = self.tmp / "outside_ws"
        outside.mkdir()
        (outside / "Cargo.toml").write_text('[package]\nname = "esc"\nversion = "0.1.0"\n')

        # Reject .. segments before globbing.
        fx.write_files(self.repo, {
            "Cargo.toml": '[workspace]\nmembers = ["../outside_ws"]\n',
        })
        with self.assertRaisesRegex(ValueError, r"\.\."):
            build_index.parse_workspace_toml(self.repo)

        # Empty-manifest glob with root [package] must fail closed.
        repo_empty = self.tmp / "empty_glob_root"
        repo_empty.mkdir()
        fx.write_files(repo_empty, {
            "Cargo.toml": '[workspace]\nmembers = ["crates/*"]\n[package]\nname = "rootpkg"\nversion = "0.1.0"\n',
            "%s/main.rs" % SRC_DIR: "fn main() {}\n",
        })
        (repo_empty / "crates" / "empty").mkdir(parents=True)
        with self.assertRaisesRegex(ValueError, "matched no manifests"):
            build_index.parse_workspace_toml(repo_empty)

        # Dangling outside-repo symlink Cargo.toml with root [package] must fail closed.
        repo_sym = self.tmp / "sym_glob_root"
        repo_sym.mkdir()
        fx.write_files(repo_sym, {
            "Cargo.toml": '[workspace]\nmembers = ["crates/*"]\n[package]\nname = "rootpkg"\nversion = "0.1.0"\n',
            "%s/main.rs" % SRC_DIR: "fn main() {}\n",
        })
        (repo_sym / "crates" / "broken").mkdir(parents=True)
        (repo_sym / "crates" / "broken" / "Cargo.toml").symlink_to(self.tmp / "missing_outside.toml")
        with self.assertRaisesRegex(ValueError, "escapes repository root"):
            build_index.parse_workspace_toml(repo_sym)

        # Dangling in-repo symlink Cargo.toml must fail closed.
        repo_dang = self.tmp / "dang_in_repo"
        repo_dang.mkdir()
        fx.write_files(repo_dang, {
            "Cargo.toml": '[workspace]\nmembers = ["crates/*"]\n[package]\nname = "rootpkg"\nversion = "0.1.0"\n',
            "%s/main.rs" % SRC_DIR: "fn main() {}\n",
        })
        (repo_dang / "crates" / "broken").mkdir(parents=True)
        (repo_dang / "crates" / "broken" / "Cargo.toml").symlink_to(repo_dang / "nonexistent.toml")
        with self.assertRaisesRegex(ValueError, "dangling"):
            build_index.parse_workspace_toml(repo_dang)

    def test_workspace_exclude_descendants_and_ws_dep_path_validation(self):
        fx.write_files(self.repo, {
            "Cargo.toml": (
                "[workspace]\n"
                'members = ["crates/keep", "crates/arch/*"]\n'
                'exclude = ["./crates/arch"]\n'
            ),
            "crates/keep/Cargo.toml": '[package]\nname = "keep"\nversion = "0.1.0"\n',
            "crates/keep/src/lib.rs": "// keep\n",
            "crates/arch/sub/Cargo.toml": '[package]\nname = "sub"\nversion = "0.1.0"\n',
            "crates/arch/sub/src/lib.rs": "// sub\n",
        })
        meta = build_index.parse_workspace_toml(self.repo)
        self.assertEqual([p["name"] for p in meta["packages"]], ["keep"])

        # Empty ws_spec["path"] must fail closed.
        repo_ws = self.tmp / "bad_ws_dep"
        repo_ws.mkdir()
        fx.write_files(repo_ws, {
            "Cargo.toml": (
                "[workspace]\n"
                'members = ["crates/a"]\n'
                "[workspace.dependencies]\n"
                'bad = { path = "" }\n'
            ),
            "crates/a/Cargo.toml": (
                '[package]\nname = "a"\nversion = "0.1.0"\n'
                "[dependencies]\nbad = { workspace = true }\n"
            ),
        })
        with self.assertRaisesRegex(ValueError, "path must be a non-empty string"):
            build_index.parse_workspace_toml(repo_ws)

    def test_discover_targets_dedups_renamed_default_paths(self):
        fx.write_files(self.repo, {
            "Cargo.toml": (
                '[package]\nname = "demo"\nversion = "0.1.0"\n'
                '[[bin]]\nname = "custom-cli"\npath = "%s/main.rs"\n'
                '[[bin]]\nname = "renamed-tool"\npath = "%s/bin/tool.rs"\n'
                '[[test]]\nname = "renamed_it"\npath = "tests/orig_it.rs"\n'
                '[[bench]]\nname = "renamed_b"\npath = "benches/orig_b.rs"\n'
                % (SRC_DIR, SRC_DIR)
            ),
            "%s/main.rs" % SRC_DIR: "fn main() {}\n",
            "%s/bin/tool.rs" % SRC_DIR: "fn main() {}\n",
            "tests/orig_it.rs": "// test\n",
            "benches/orig_b.rs": "// bench\n",
        })
        meta = build_index.parse_workspace_toml(self.repo)
        got = sorted((t["name"], t["kind"][0]) for t in meta["packages"][0]["targets"])
        self.assertEqual(got, [
            ("custom-cli", "bin"),
            ("renamed-tool", "bin"),
            ("renamed_b", "bench"),
            ("renamed_it", "test"),
        ])

    def test_self_dep_normal_and_build_cycles_fail_closed_dev_allowed(self):
        for section in ("dependencies", "build-dependencies"):
            with self.subTest(section=section):
                sub = self.tmp / ("self_%s" % section.replace("-", "_"))
                sub.mkdir()
                fx.write_files(sub, {
                    "Cargo.toml": (
                        '[package]\nname = "selfdep"\nversion = "0.1.0"\n'
                        '[%s]\nselfdep = { path = "." }\n' % section
                    ),
                })
                with self.assertRaisesRegex(ValueError, "cyclic workspace dependency"):
                    build_index.build_index(sub, sub / "idx.db", metadata_backend="toml")

        dev = self.tmp / "self_dev"
        dev.mkdir()
        fx.write_files(dev, {
            "Cargo.toml": (
                '[package]\nname = "selfdev"\nversion = "0.1.0"\n'
                '[dev-dependencies]\nselfdev = { path = "." }\n'
            ),
        })
        build_index.build_index(dev, dev / "idx.db", metadata_backend="toml")


class TestImpactScriptWorkspaceTests(unittest.TestCase):
    def test_workspace_foundational_and_leaf_paths(self):
        for path in (
            "crates/ai-memory-core/src/lib.rs",
            "crates/ai-memory-security/src/lib.rs",
            "crates/ai-memory-sal/src/lib.rs",
            "crates/ai-memory-store-sqlite/src/lib.rs",
            "crates/ai-memory-store-postgres/src/lib.rs",
            "crates/ai-memory-federation/src/lib.rs",
            "crates/ai-memory-workspace-hack/Cargo.toml",
            "crates/ai-memory-ffi/build.rs",
        ):
            with self.subTest(path=path):
                self.assertTrue(test_impact.is_foundational(path))
        self.assertFalse(test_impact.is_foundational("crates/ai-memory-http/src/handlers/memories.rs"))

    def test_workspace_compute_impact_and_parity_tests(self):
        with fx.make_scratch() as scratch:
            root = Path(scratch)
            fx.write_files(root, {
                "tests/memories_query.rs": "// root test\n",
                "crates/ai-memory-http/src/handlers/memories_query.rs": "// src\n",
                "crates/ai-memory-http/tests/http_smoke.rs": "// crate test\n",
                "crates/ai-memory-core/tests/route_count_invariant.rs": "// parity test\n",
            })
            out = test_impact.compute_impact(root, ["crates/ai-memory-http/src/handlers/memories_query.rs"])
            self.assertIn("memories_query", out)
            self.assertIn("route_count_invariant", out)
            direct = test_impact.compute_impact(root, ["crates/ai-memory-http/tests/http_smoke.rs"])
            self.assertIn("http_smoke", direct)
            self.assertIn("route_count_invariant", direct)

    def test_src_tests_subdir_not_misclassified_as_direct_test_binary(self):
        with fx.make_scratch() as scratch:
            root = Path(scratch)
            fx.write_files(root, {
                "crates/ai-memory-http/src/tests/other_target.rs": "// src test helper\n",
                "crates/ai-memory-http/tests/other_target.rs": "// real crate test\n",
                "crates/ai-memory-http/tests/tests/main.rs": "// named tests\n",
            })
            # Patch tokenise so ONLY direct-target matching can produce hits.
            with mock.patch.object(test_impact, "tokenise", return_value=set()):
                out = test_impact.compute_impact(
                    root, ["crates/ai-memory-http/src/tests/other_target.rs"])
                self.assertEqual(out, [])
                out_nested = test_impact.compute_impact(
                    root, ["crates/ai-memory-http/src/tests/tests/main.rs"])
                self.assertEqual(out_nested, [])
                direct = test_impact.compute_impact(
                    root, ["crates/ai-memory-http/tests/other_target.rs"])
                self.assertEqual(direct, ["other_target"])
                sub_direct = test_impact.compute_impact(
                    root, ["crates/ai-memory-http/tests/tests/main.rs"])
                self.assertEqual(sub_direct, ["tests"])


if __name__ == "__main__":
    unittest.main()
