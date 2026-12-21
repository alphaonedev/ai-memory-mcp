"""Tests for scripts/check_a2a_docs_coverage.py (issue #10784, PR #10794 round 2).

Every expected set and line below is written out by hand; none is computed
from the gate's own parser. Each mutant test builds a small fixture tree,
breaks one thing and asserts the exact failure line, so a gate that drops
the check goes red here.

Classes covered:
  A  every source item (tool, route, CLI verb at every depth, env var, env
     prefix, config key) is in the manifest or in a reasoned exclusion;
  B  a section counts only when a reader sees it (rendered heading, labelled
     non-empty body, resolvable src reference, HTML anchor), in linear time;
  C  the MCP parameter tables match the request structs.
"""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SCRATCH = ROOT / ".local-runs"
GATE_PATH = ROOT / "scripts" / "check_a2a_docs_coverage.py"

spec = importlib.util.spec_from_file_location("check_a2a_docs_coverage", GATE_PATH)
assert spec is not None and spec.loader is not None
gate = importlib.util.module_from_spec(spec)
sys.modules["check_a2a_docs_coverage"] = gate
spec.loader.exec_module(gate)

# Wall-clock ceilings for the scale tests. The linear gate takes well under a
# second on these inputs; the quadratic round-1 gate took 4.8 s at 40K headings.
SCALE_CEILING_SECS = 3.0
BIG_DOC_LINES = 100_000
BIG_DOC_HEADINGS = 40_000
LONG_SPACE_RUN = 32_000

FIXTURE_SRC = {
    "src/mcp/registry.rs": """\
pub mod tool_names {
    pub const MEMORY_NOTIFY: &str = "memory_notify";
}
""",
    "src/mcp/tools/notify.rs": """\
use crate::mcp::registry::McpTool;

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
pub struct NotifyRequest {
    pub target_agent_id: String,
    #[serde(default)]
    pub tier: Option<String>,
    pub namespace: Option<String>,
}

pub fn handle_notify(params: &Value) -> Result<Value, String> {
    let ns = crate::mcp::param_guard::require_str(params, param_names::NAMESPACE)?;
    Ok(ns)
}

pub struct NotifyTool;

impl McpTool for NotifyTool {
    fn name() -> &'static str {
        crate::mcp::registry::tool_names::MEMORY_NOTIFY
    }
    fn input_schema() -> Value {
        crate::mcp::registry::input_schema_for::<NotifyRequest>()
    }
}
""",
    "src/handlers/routes.rs": """\
pub const NOTIFY: &str = "/api/v1/notify";
""",
    "src/lib.rs": """\
pub fn router() -> Router {
    Router::new()
        .route(routes::NOTIFY, post(handlers::notify))
}
""",
    "src/daemon_runtime.rs": """\
#[derive(Subcommand)]
pub enum Command {
    /// Send a message.
    Notify(NotifyArgs),
    Agents(AgentsArgs),
}
""",
    "src/cli/agents.rs": """\
#[derive(Args)]
pub struct NotifyArgs {
    #[arg(long, env = "AI_MEMORY_AGENT_ID")]
    pub agent_id: Option<String>,
}

#[derive(Args)]
pub struct AgentsArgs {
    #[command(subcommand)]
    pub action: Option<AgentsAction>,
}

#[derive(Subcommand)]
pub enum AgentsAction {
    Register(RegisterArgs),
    List,
}

#[derive(Args)]
pub struct RegisterArgs {
    #[arg(long)]
    pub agent_id: String,
}
""",
    "src/config.rs": """\
#[derive(Debug, Deserialize, JsonSchema)]
pub struct AppConfig {
    pub tier: Option<String>,
    pub webhook: Option<WebhookConfig>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct WebhookConfig {
    pub secret_file: Option<String>,
}
""",
}

FIXTURE_MANIFEST = """\
mcp_tool memory_notify
http_route POST /api/v1/notify
cli_verb notify
cli_verb agents
cli_verb agents register
env_var AI_MEMORY_AGENT_ID
config_key webhook.secret_file
"""

FIXTURE_EXCLUSIONS = """\
cli_verb agents list -- not-a2a: listing is covered by the registry page of the main CLI reference
config_key tier -- not-a2a: storage tier default for a single agent's own writes
"""


def section(key: str, labels: tuple[str, ...], body: str = "text") -> str:
    parts = [f"### `{key}`", "", "<!-- src: src/lib.rs:2 -->", ""]
    for label in labels:
        parts += [f"**{label}**: {body}", ""]
    return "\n".join(parts) + "\n"


OP = gate.OPERATION_LABELS
SETTING = gate.SETTING_LABELS

TOOL_SECTION = """\
### `memory_notify`

<!-- src: src/mcp/tools/notify.rs:4 -->

**Purpose**: send a message.

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `target_agent_id` | string | yes | Recipient. |
| `tier` | string | no | Tier. |
| `namespace` | string | yes (handler) | Namespace. |

**Request**: see below.

**Response**: the row.

**Errors**: refusals.

**Auth**: agent key.

"""

FIXTURE_DOC = (
    "# Reference\n\n"
    + TOOL_SECTION
    + section("POST /api/v1/notify", OP)
    + section("ai-memory notify", OP)
    + section("ai-memory agents", OP)
    + section("ai-memory agents register", OP)
    + section("AI_MEMORY_AGENT_ID", SETTING)
    + section("webhook.secret_file", SETTING)
)

# Anchors written by hand from the slug rule (lower case, every run of
# characters outside [a-z0-9_] becomes one hyphen, ends trimmed).
FIXTURE_ANCHORS = (
    "memory_notify",
    "post-api-v1-notify",
    "ai-memory-notify",
    "ai-memory-agents",
    "ai-memory-agents-register",
    "ai_memory_agent_id",
    "webhook-secret_file",
)


def fixture_html(anchors: tuple[str, ...] = FIXTURE_ANCHORS) -> str:
    return "<html><body>" + "".join(f'<h3 id="{a}">x</h3>' for a in anchors) + "</body></html>\n"


class Tree:
    """A throwaway fixture repository under .local-runs (never tmpfs)."""

    def __init__(self) -> None:
        SCRATCH.mkdir(exist_ok=True)
        self._tmp = tempfile.TemporaryDirectory(dir=SCRATCH, prefix="a2a-gate-")
        self.root = Path(self._tmp.name)
        for rel, text in FIXTURE_SRC.items():
            self.write(rel, text)
        self.write("docs/a2a/MANIFEST.txt", FIXTURE_MANIFEST)
        self.write("docs/a2a/EXCLUSIONS.txt", FIXTURE_EXCLUSIONS)
        self.write("docs/a2a/ref.md", FIXTURE_DOC)
        self.write("docs/a2a/ref.html", fixture_html())

    def write(self, rel: str, text: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def read(self, rel: str) -> str:
        return (self.root / rel).read_text(encoding="utf-8")

    def append(self, rel: str, text: str) -> None:
        self.write(rel, self.read(rel) + text)

    def replace(self, rel: str, old: str, new: str) -> None:
        text = self.read(rel)
        assert old in text, (rel, old)
        self.write(rel, text.replace(old, new, 1))

    def run(self) -> tuple[int, list[str], str]:
        return gate.run(self.root)

    def close(self) -> None:
        self._tmp.cleanup()


class FixtureCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tree = Tree()

    def tearDown(self) -> None:
        self.tree.close()

    def assert_fails_with(self, line: str) -> None:
        code, failures, _summary = self.tree.run()
        self.assertEqual(code, gate.EXIT_FAIL, failures)
        self.assertIn(line, failures)

    def assert_usage_error(self, fragment: str) -> None:
        with self.assertRaises(gate.GateError) as ctx:
            self.tree.run()
        self.assertIn(fragment, str(ctx.exception))


class BaselineTest(FixtureCase):
    def test_fixture_passes_with_true_counts(self) -> None:
        code, failures, summary = self.tree.run()
        self.assertEqual(failures, [])
        self.assertEqual(code, gate.EXIT_OK)
        self.assertEqual(
            summary,
            "a2a-docs-coverage: source_items=9 manifest=7 documented=7 excluded=2 unclassified=0",
        )

    def test_derived_source_set(self) -> None:
        items = {item.label() for item in gate.derive_source(self.tree.root)}
        self.assertEqual(
            items,
            {
                "mcp_tool memory_notify",
                "http_route POST /api/v1/notify",
                "cli_verb notify",
                "cli_verb agents",
                "cli_verb agents register",
                "cli_verb agents list",
                "env_var AI_MEMORY_AGENT_ID",
                "config_key tier",
                "config_key webhook.secret_file",
            },
        )


class ClassAMutants(FixtureCase):
    """Class A: every source item is classified; mutants from the review."""

    def test_new_tool_const_outside_any_name_pattern(self) -> None:
        self.tree.replace(
            "src/mcp/registry.rs",
            "}\n",
            '    pub const HANDOFF: &str = "handoff_to_peer";\n}\n',
        )
        self.assert_fails_with("source item not in manifest or exclusions: mcp_tool handoff_to_peer")

    def test_tool_impl_with_literal_name(self) -> None:
        self.tree.append(
            "src/mcp/tools/notify.rs",
            "impl McpTool for HandoffTool {\n    fn name() -> &'static str {\n        \"memory_handoff\"\n    }\n}\n",
        )
        self.assert_fails_with("source item not in manifest or exclusions: mcp_tool memory_handoff")

    def test_tool_impl_with_unclassifiable_name_is_usage_error(self) -> None:
        self.tree.append(
            "src/mcp/tools/notify.rs",
            "impl McpTool for OddTool {\n    fn name() -> &'static str {\n        pick_name()\n    }\n}\n",
        )
        self.assert_usage_error("cannot classify the tool name expression `pick_name()`")

    def test_route_in_another_file(self) -> None:
        self.tree.append("src/handlers/routes.rs", 'pub const NOTIFY_BULK: &str = "/api/v1/notify/bulk";\n')
        self.tree.write(
            "src/handlers/extra.rs",
            "pub fn extra(r: Router) -> Router {\n    r.route(crate::handlers::routes::NOTIFY_BULK, post(h))\n}\n",
        )
        self.assert_fails_with("source item not in manifest or exclusions: http_route POST /api/v1/notify/bulk")

    def test_written_out_route_path(self) -> None:
        self.tree.replace(
            "src/lib.rs",
            "post(handlers::notify))",
            'post(handlers::notify))\n        .route("/api/v1/notify/literal", get(h).delete(h2))',
        )
        code, failures, _ = self.tree.run()
        self.assertEqual(code, gate.EXIT_FAIL)
        self.assertIn("source item not in manifest or exclusions: http_route GET /api/v1/notify/literal", failures)
        self.assertIn("source item not in manifest or exclusions: http_route DELETE /api/v1/notify/literal", failures)

    def test_unclassifiable_route_forms_are_usage_errors(self) -> None:
        forms = {
            '.route(&format!("/api/{}", v), get(h))': "route path form is not classifiable",
            ".route(routes::NO_SUCH, get(h))": "route path constant NO_SUCH is not defined",
            '.route("/api/v1/x", on(MethodFilter::GET, h))': "route method form is not classifiable",
            '.nest("/api", inner)': "router registration form `.nest(` is not classifiable",
        }
        for form, fragment in forms.items():
            with self.subTest(form=form):
                tree = Tree()
                try:
                    tree.replace("src/lib.rs", "post(handlers::notify))", f"post(handlers::notify))\n        {form}")
                    with self.assertRaises(gate.GateError) as ctx:
                        tree.run()
                    self.assertIn(fragment, str(ctx.exception))
                finally:
                    tree.close()

    def test_routes_in_comments_and_test_code_are_not_source(self) -> None:
        self.tree.replace(
            "src/lib.rs",
            "post(handlers::notify))",
            'post(handlers::notify))\n        // .route("/api/v1/commented", get(h))\n'
            '        /* .route("/api/v1/blocked", get(h)) */',
        )
        self.tree.append(
            "src/lib.rs",
            '#[cfg(test)]\nmod tests {\n    fn t() { Router::new().route("/api/v1/mock", post(m)); }\n}\n',
        )
        self.tree.write("src/handlers/tests.rs", 'fn t() { Router::new().route("/api/v1/mock2", post(m)); }\n')
        code, failures, _ = self.tree.run()
        self.assertEqual(failures, [])
        self.assertEqual(code, gate.EXIT_OK)

    def test_nested_subcommand(self) -> None:
        self.tree.replace("src/cli/agents.rs", "    List,\n", "    List,\n    Remove(RegisterArgs),\n")
        self.assert_fails_with("source item not in manifest or exclusions: cli_verb agents remove")

    def test_subcommand_at_third_depth(self) -> None:
        self.tree.replace("src/cli/agents.rs", "    List,\n", "    List,\n    Keys(KeysArgs),\n")
        self.tree.append(
            "src/cli/agents.rs",
            "pub struct KeysArgs {\n    #[command(subcommand)]\n    pub action: KeysAction,\n}\n"
            "pub enum KeysAction {\n    Rotate { #[arg(long)] force: bool },\n}\n",
        )
        code, failures, _ = self.tree.run()
        self.assertIn("source item not in manifest or exclusions: cli_verb agents keys", failures)
        self.assertIn("source item not in manifest or exclusions: cli_verb agents keys rotate", failures)

    def test_command_name_override_and_comment_lookalike(self) -> None:
        self.tree.replace(
            "src/daemon_runtime.rs",
            "    Agents(AgentsArgs),\n",
            '    Agents(AgentsArgs),\n    // #[command(name = "bogus")]\n    /* #[command(name = "bogus2")] */\n'
            '    HTTPServer(RegisterArgs),\n    #[command(name = "wake-listen")]\n    WakeListener(RegisterArgs),\n'
            "    ImportV2(RegisterArgs),\n",
        )
        code, failures, _ = self.tree.run()
        self.assertIn("source item not in manifest or exclusions: cli_verb http-server", failures)
        self.assertIn("source item not in manifest or exclusions: cli_verb wake-listen", failures)
        self.assertIn("source item not in manifest or exclusions: cli_verb import-v2", failures)
        self.assertFalse([f for f in failures if "bogus" in f], failures)

    def test_kebab_matches_clap_rename_rules(self) -> None:
        cases = {
            "Notify": "notify",
            "WakeListen": "wake-listen",
            "HTTPServer": "http-server",
            "ImportV2": "import-v2",
            "V2Import": "v2-import",
            "A2aSend": "a2a-send",
            "Reembed": "reembed",
        }
        for variant, expected in cases.items():
            with self.subTest(variant=variant):
                self.assertEqual(gate.kebab(variant), expected)

    def test_new_env_var(self) -> None:
        self.tree.replace("src/lib.rs", "pub fn router", 'const K: &str = "AI_MEMORY_NEW_KNOB";\npub fn router')
        self.assert_fails_with("source item not in manifest or exclusions: env_var AI_MEMORY_NEW_KNOB")

    def test_env_prefix_literal(self) -> None:
        self.tree.replace("src/lib.rs", "pub fn router", 'const P: &str = "AI_MEMORY_WAKE_";\npub fn router')
        self.assert_fails_with("source item not in manifest or exclusions: env_prefix AI_MEMORY_WAKE_")

    def test_dynamic_env_name_is_usage_error(self) -> None:
        self.tree.replace("src/lib.rs", "pub fn router", 'fn k(v: &str) -> String { format!("AI_MEMORY_{v}") }\npub fn router')
        self.assert_usage_error("environment name literal `AI_MEMORY_{v}` is not classifiable")

    def test_env_in_comment_or_test_is_not_source(self) -> None:
        self.tree.replace("src/lib.rs", "pub fn router", '// "AI_MEMORY_COMMENTED"\npub fn router')
        self.tree.append("src/lib.rs", '#[cfg(test)]\nfn t() { let _ = "AI_MEMORY_TEST_ONLY"; }\n')
        code, failures, _ = self.tree.run()
        self.assertEqual(failures, [])

    def test_new_config_key_nested(self) -> None:
        self.tree.replace(
            "src/config.rs", "    pub secret_file: Option<String>,\n",
            "    pub secret_file: Option<String>,\n    #[serde(rename = \"max-retries\")]\n    pub max_retries: u32,\n"
            "    #[serde(skip)]\n    pub cached: u32,\n",
        )
        self.assert_fails_with("source item not in manifest or exclusions: config_key webhook.max-retries")
        code, failures, _ = self.tree.run()
        self.assertFalse([f for f in failures if "cached" in f], failures)

    def test_stale_exclusion(self) -> None:
        self.tree.append(
            "docs/a2a/EXCLUSIONS.txt",
            "cli_verb no-such-verb -- not-a2a: this verb was removed from the command enum long ago\n",
        )
        self.assert_fails_with("exclusion names an item not in source: cli_verb no-such-verb")

    def test_stale_manifest_item(self) -> None:
        self.tree.append("docs/a2a/MANIFEST.txt", "mcp_tool memory_gone\n")
        self.assert_fails_with("manifest item not in source: mcp_tool memory_gone")

    def test_exclusion_reason_forms(self) -> None:
        cases = {
            "cli_verb agents list -- x": "exclusion for cli_verb agents list: reason must be `<class>: <text>`",
            "cli_verb agents list -- because: listing is covered elsewhere in the reference":
                "exclusion for cli_verb agents list: unknown reason class `because`",
            "cli_verb agents list -- not-a2a: short": "exclusion for cli_verb agents list: reason text under 24 characters",
            "cli_verb agents list": "exclusion line lacks ` -- <class>: <text>`: cli_verb agents list",
        }
        for line, expected in cases.items():
            with self.subTest(line=line):
                tree = Tree()
                try:
                    tree.replace(
                        "docs/a2a/EXCLUSIONS.txt",
                        "cli_verb agents list -- not-a2a: listing is covered by the registry page of the main CLI reference",
                        line,
                    )
                    code, failures, _ = tree.run()
                    self.assertEqual(code, gate.EXIT_FAIL)
                    self.assertIn(expected, failures)
                finally:
                    tree.close()

    def test_item_both_listed_and_excluded(self) -> None:
        self.tree.append("docs/a2a/MANIFEST.txt", "cli_verb agents list\n")
        self.assert_fails_with("item both in manifest and exclusions: cli_verb agents list")

    def test_duplicate_manifest_line(self) -> None:
        self.tree.append("docs/a2a/MANIFEST.txt", "cli_verb notify\n")
        self.assert_fails_with("duplicate manifest line: cli_verb notify")

    def test_unknown_kind(self) -> None:
        self.tree.append("docs/a2a/MANIFEST.txt", "widget frob\n")
        self.assert_fails_with("manifest line has unknown kind `widget`: widget frob")


CFG_PROBE = "AI_MEMORY_CFG_PROBE"
CFG_MAX_ATOMS_OVER = 13  # one more free predicate than the evaluator enumerates
CFG_DEEP_NOTS = 100  # nesting past the evaluator's depth bound
CFG_LONG_TERMS = 20_000  # a 100K+ character cfg expression

# Hand-written: the cfg condition, and whether the item it guards is test-only
# (reachable when `test` is true and never when it is false, for every value of
# every other predicate). Anything the evaluator cannot read fully is production.
CFG_TEST_ONLY = {
    "test": True,
    "  test\n ": True,
    "all(test, unix)": True,
    "all(unix, test)": True,
    "all(test,)": True,
    'all(test, feature = "x")': True,
    "all(test, not(windows))": True,
    "not(not(test))": True,
    "any(test, all(test, unix))": True,
    "all(any(test, test), unix)": True,
    'all(test, any(unix, feature = "y"))': True,
}
CFG_PRODUCTION = {
    "unix": False,
    "not(test)": False,
    "any(unix, test)": False,
    "any(test, unix)": False,
    "not(any(test, unix))": False,
    'not(any(test, feature = "x"))': False,
    'any(test, feature = "test-support")': False,
    'any(test, feature = "test")': False,
    'feature = "test"': False,
    "all(not(test), unix)": False,
    "any(test, not(test))": False,
    "all(test, not(test))": False,
    "any(all(test, unix), windows)": False,
    "any(all(test, unix), all(test, windows), not(unix))": False,
    "any()": False,
    "all()": False,
    # Malformed or unreadable forms count as production.
    "all(test unix)": False,
    "test()": False,
    "not(test, unix)": False,
    "not()": False,
    "nonsense(test)": False,
    'test = "1"': False,
    "all(test, $x)": False,
    'all(test, feature = r"x")': False,
    "all(test, sym::x)": False,
    "all(test, 1)": False,
    "all(test, ,unix)": False,
    "all(test))": False,
    "not(" * CFG_DEEP_NOTS + "test" + ")" * CFG_DEEP_NOTS: False,
    "all(test, " + ", ".join(f"p{i}" for i in range(CFG_MAX_ATOMS_OVER)) + ")": False,
}


def cfg_probe_survives(cfg_text: str, attr: str = "cfg") -> bool:
    """True when the item under ``#[<attr>(<cfg_text>)]`` stays in the source model."""
    text = f'#[{attr}({cfg_text})]\nconst K: &str = "{CFG_PROBE}";\n'
    code, skel, literals = gate.lex_rust(text)
    rust = gate.RustFile("src/probe.rs", text, code, skel, literals)
    gate.strip_test_regions(rust)
    return any(CFG_PROBE in body for _pos, body in rust.literals) and CFG_PROBE in rust.code


class CfgEvaluationN1(FixtureCase):
    """N1: a cfg item is test-only only when its condition needs `test` true."""

    def test_test_only_conditions_are_stripped(self) -> None:
        for cfg_text, test_only in CFG_TEST_ONLY.items():
            with self.subTest(cfg=cfg_text):
                self.assertEqual(not cfg_probe_survives(cfg_text), test_only)

    def test_production_conditions_are_kept(self) -> None:
        for cfg_text, test_only in CFG_PRODUCTION.items():
            with self.subTest(cfg=cfg_text[:80]):
                self.assertEqual(not cfg_probe_survives(cfg_text), test_only)

    def test_cfg_attr_is_production(self) -> None:
        self.assertTrue(cfg_probe_survives("test, allow(dead_code)", attr="cfg_attr"))
        self.assertTrue(cfg_probe_survives("test, cfg(test)", attr="cfg_attr"))

    def test_production_item_under_any_test_is_a_finding(self) -> None:
        self.tree.replace(
            "src/lib.rs", "pub fn router",
            '#[cfg(any(test, feature = "test-support"))]\nconst K: &str = "AI_MEMORY_SHIPPED_KNOB";\npub fn router',
        )
        self.assert_fails_with("source item not in manifest or exclusions: env_var AI_MEMORY_SHIPPED_KNOB")

    def test_production_module_under_any_test_is_loaded(self) -> None:
        self.tree.replace("src/lib.rs", "pub fn router", "#[cfg(any(unix, test))]\nmod knobs;\npub fn router")
        self.tree.write("src/knobs.rs", 'pub const K: &str = "AI_MEMORY_MODULE_KNOB";\n')
        self.assert_fails_with("source item not in manifest or exclusions: env_var AI_MEMORY_MODULE_KNOB")

    def test_test_only_item_is_still_skipped(self) -> None:
        self.tree.replace(
            "src/lib.rs", "pub fn router", '#[cfg(all(test, unix))]\nconst K: &str = "AI_MEMORY_TEST_KNOB";\npub fn router'
        )
        code, failures, _ = self.tree.run()
        self.assertEqual(failures, [])
        self.assertEqual(code, gate.EXIT_OK)

    def test_long_cfg_expression_is_bounded(self) -> None:
        long_any = "any(" + "unix, " * CFG_LONG_TERMS + "test)"
        long_all = "all(test, " + ", ".join(f"q{i}" for i in range(CFG_LONG_TERMS)) + ")"
        self.assertGreater(len(long_all), 100_000)
        started = time.monotonic()
        self.assertTrue(cfg_probe_survives(long_any))
        self.assertTrue(cfg_probe_survives(long_all))
        self.assertLess(time.monotonic() - started, SCALE_CEILING_SECS)


# N2: every derivation form is classified or is a finding (exit 2), never skipped.
# Expected outcomes are written out by hand, never computed by the gate.
CLAP_ENV_FINDING = "clap `env` without a literal name is not classifiable"
CLAP_ENV_UNREADABLE = (
    "#[arg(long, env)]",
    "#[arg(env, long)]",
    "#[arg(long, env = ENV_NAME)]",
    "#[clap(long, env)]",
    "#[arg(long,\n        env,\n    )]",
    '#[arg(long, env = concat!("AI_MEMORY_", "X"))]',
)
CLAP_ENV_READABLE = (
    '#[arg(long, help = "reads env, then env = x")]',
    "#[arg(long, environment_hint = true)]",
)
CONCAT_DERIVED = {
    'concat!("AI_MEMORY_", "SPLIT_KNOB")': "AI_MEMORY_SPLIT_KNOB",
    'concat!("AI_MEMORY", "_JOINED_KNOB")': "AI_MEMORY_JOINED_KNOB",
    'concat!("AI_MEMORY_SPL", "IT_MID")': "AI_MEMORY_SPLIT_MID",
    'const_format::concatcp!("AI_MEMORY_", "CP_KNOB")': "AI_MEMORY_CP_KNOB",
    'concat!("AI_MEMORY_NUM_", 1)': "AI_MEMORY_NUM_1",
    'formatcp!("AI_MEMORY_FMT_KNOB")': "AI_MEMORY_FMT_KNOB",
    'concat!["AI_MEMORY_", "BRACKET_KNOB"]': "AI_MEMORY_BRACKET_KNOB",
}
CONCAT_PIECES_NOT_ITEMS = ("env_prefix AI_MEMORY_", "env_var AI_MEMORY_SPL")
CONCAT_FINDING = "builds an environment name from a non-literal argument"
CONCAT_UNREADABLE = (
    'concatcp!("AI_MEMORY_", SUFFIX)',
    'concat!("AI_MEMORY", env!("X"))',
    'formatcp!("AI_MEMORY_{}", SUFFIX)',
    'concat!(PREFIX, "_AI_MEMORY_TAIL")',
)
CONCAT_READABLE = ('concat!("a prompt with no environment name: ", env!("CARGO_PKG_NAME"))',)
# N3: a reason is prose, not padding. Expected lines written out by hand.
N3_BASELINE_EXCLUSION = (
    "cli_verb agents list -- not-a2a: listing is covered by the registry page of the main CLI reference"
)
N3_RUN = "exclusion for cli_verb agents list: reason text has a run of single characters"
N3_WORDS = "exclusion for cli_verb agents list: reason text has under 4 distinct words"
# A refused exclusion leaves its item unlisted, so the gate names that too.
N3_UNLISTED = "source item not in manifest or exclusions: cli_verb agents list"
N3_PADDED_REASONS = {
    "not-a2a: aaaaaaaaaaaaaaaaaaaaaaaaaaaa": N3_RUN,
    "not-a2a: a b c d e f g h i j k l m n o p": N3_RUN,
    "not-a2a: x x x x x x x x x x x x x x x x": N3_RUN,
    "not-a2a: ........................": N3_RUN,
    "not-a2a: listing lives in a b c reference docs": N3_RUN,
    "internal: padding padding padding padding": N3_WORDS,
    "internal: one two three, one two three, one two": N3_WORDS,
    "deprecated: Reason REASON reason Text text TEXT": N3_WORDS,
    "deprecated: 12345678 12345678 12345678 1234": N3_WORDS,
}
N3_PROSE_REASONS = (
    "not-a2a: see section 4 of the ops guide for this verb",
    "not-a2a: listing is a read of the registry, covered by the CLI reference",
    "test-harness: read only in test and debug builds; a release build never reads it",
)
N3_LONG_REASON_WORDS = 20_000  # a 100K+ character reason
N2_UNCLOSED_RUNS = 20_000  # unclosed concat! and #[arg( openers, 900K+ characters
SERDE_PAREN_FORMS = {
    '#[serde(rename(deserialize = "secret_in"))]': "serde `rename(...)` form is not classifiable",
    '#[serde(rename(serialize = "a", deserialize = "b"))]': "serde `rename(...)` form is not classifiable",
    '#[serde(alias("old"))]': "serde `alias(...)` form is not classifiable",
}


class DerivationFormsN2(FixtureCase):
    """N2: bare clap env, concat!-built names and serde aliases are derived or refused."""

    def run_variant(self, rel: str, old: str, new: str) -> tuple[Tree, Exception | None, list[str]]:
        tree = Tree()
        tree.replace(rel, old, new)
        try:
            _code, failures, _ = tree.run()
        except gate.GateError as error:
            return tree, error, []
        return tree, None, failures

    def test_unreadable_clap_env_is_a_finding(self) -> None:
        for form in CLAP_ENV_UNREADABLE:
            with self.subTest(form=form):
                tree, error, failures = self.run_variant(
                    "src/cli/agents.rs", '#[arg(long, env = "AI_MEMORY_AGENT_ID")]', form
                )
                tree.close()
                self.assertIsNotNone(error, failures)
                self.assertIn(CLAP_ENV_FINDING, str(error))
                self.assertIn("src/cli/agents.rs:", str(error))

    def test_readable_clap_attributes_are_not_findings(self) -> None:
        for form in CLAP_ENV_READABLE:
            with self.subTest(form=form):
                tree, error, failures = self.run_variant(
                    "src/cli/agents.rs", "#[arg(long)]\n    pub agent_id: String", form + "\n    pub agent_id: String"
                )
                tree.close()
                self.assertIsNone(error)
                self.assertEqual(failures, [])

    def test_let_binding_named_env_is_not_clap(self) -> None:
        self.tree.replace("src/mcp/tools/notify.rs", "    Ok(ns)\n", "    let env = 3;\n    let _ = env == 3;\n    Ok(ns)\n")
        code, failures, _ = self.tree.run()
        self.assertEqual(failures, [])
        self.assertEqual(code, gate.EXIT_OK)

    def test_concat_names_are_derived_whole(self) -> None:
        for form, name in CONCAT_DERIVED.items():
            with self.subTest(form=form):
                tree, error, failures = self.run_variant(
                    "src/handlers/routes.rs", "\n", f"\npub const BUILT: &str = {form};\n"
                )
                tree.close()
                self.assertIsNone(error)
                self.assertIn(f"source item not in manifest or exclusions: env_var {name}", failures)
                for piece in CONCAT_PIECES_NOT_ITEMS:
                    self.assertNotIn(f"source item not in manifest or exclusions: {piece}", failures)

    def test_concat_with_a_non_literal_argument_is_a_finding(self) -> None:
        for form in CONCAT_UNREADABLE:
            with self.subTest(form=form):
                tree, error, failures = self.run_variant(
                    "src/handlers/routes.rs", "\n", f"\npub const BUILT: &str = {form};\n"
                )
                tree.close()
                self.assertIsNotNone(error, failures)
                self.assertIn(CONCAT_FINDING, str(error))
                self.assertIn("src/handlers/routes.rs:2", str(error))

    def test_concat_without_an_environment_name_is_not_a_finding(self) -> None:
        for form in CONCAT_READABLE:
            with self.subTest(form=form):
                tree, error, failures = self.run_variant(
                    "src/handlers/routes.rs", "\n", f"\npub const BUILT: &str = {form};\n"
                )
                tree.close()
                self.assertIsNone(error)
                self.assertEqual(failures, [])

    def test_serde_alias_is_a_config_key(self) -> None:
        self.tree.replace(
            "src/config.rs",
            "    pub secret_file: Option<String>,\n",
            '    #[serde(alias = "secret_path", alias = "secret_location")]\n'
            "    pub secret_file: Option<String>,\n"
            '    #[serde(default)]\n    #[serde(rename = "renamed_key", alias = "legacy_key")]\n'
            "    pub other: Option<String>,\n",
        )
        code, failures, _ = self.tree.run()
        self.assertEqual(code, gate.EXIT_FAIL)
        expected = {
            "source item not in manifest or exclusions: config_key webhook.secret_path",
            "source item not in manifest or exclusions: config_key webhook.secret_location",
            "source item not in manifest or exclusions: config_key webhook.renamed_key",
            "source item not in manifest or exclusions: config_key webhook.legacy_key",
        }
        self.assertEqual(set(failures), expected)

    def test_serde_alias_on_a_table_field_names_every_nested_key(self) -> None:
        self.tree.replace(
            "src/config.rs",
            "    pub webhook: Option<WebhookConfig>,\n",
            '    #[serde(alias = "hook")]\n    pub webhook: Option<WebhookConfig>,\n',
        )
        self.assert_fails_with("source item not in manifest or exclusions: config_key hook.secret_file")

    def test_serde_paren_forms_are_findings(self) -> None:
        for form, fragment in SERDE_PAREN_FORMS.items():
            with self.subTest(form=form):
                tree, error, failures = self.run_variant(
                    "src/config.rs",
                    "    pub secret_file: Option<String>,\n",
                    f"    {form}\n    pub secret_file: Option<String>,\n",
                )
                tree.close()
                self.assertIsNotNone(error, failures)
                self.assertIn(fragment, str(error))
        self.tree.replace(
            "src/config.rs",
            "pub struct WebhookConfig {",
            '#[serde(rename_all(deserialize = "kebab-case"))]\npub struct WebhookConfig {',
        )
        self.assert_usage_error("serde `rename_all(...)` form is not classifiable")

    def test_unclosed_macro_and_attribute_runs_are_bounded(self) -> None:
        unclosed = 'pub const X: &str = concat!("x", ' * N2_UNCLOSED_RUNS + "#[arg(long, " * N2_UNCLOSED_RUNS
        self.assertGreater(len(unclosed), 100_000)
        self.tree.write("src/handlers/unclosed.rs", unclosed)
        started = time.monotonic()
        code, failures, _ = self.tree.run()
        self.assertLess(time.monotonic() - started, SCALE_CEILING_SECS)
        # No run names an env var or carries a clap `env`, so the scan finishes with no finding.
        self.assertEqual((code, failures), (0, []))


class ReasonTextN3(FixtureCase):
    """N3: an exclusion reason has a closed class and prose text, not padding."""

    def reason_failures(self, reason: str) -> tuple[int, list[str]]:
        tree = Tree()
        try:
            tree.replace("docs/a2a/EXCLUSIONS.txt", N3_BASELINE_EXCLUSION, f"cli_verb agents list -- {reason}")
            code, failures, _ = tree.run()
        finally:
            tree.close()
        return code, failures

    def test_padded_reasons_fail(self) -> None:
        for reason, expected in N3_PADDED_REASONS.items():
            with self.subTest(reason=reason):
                code, failures = self.reason_failures(reason)
                self.assertEqual(code, gate.EXIT_FAIL)
                self.assertEqual(failures, [expected, N3_UNLISTED])

    def test_prose_reasons_pass(self) -> None:
        for reason in N3_PROSE_REASONS:
            with self.subTest(reason=reason):
                code, failures = self.reason_failures(reason)
                self.assertEqual(failures, [])
                self.assertEqual(code, gate.EXIT_OK)

    def test_reason_class_stays_closed(self) -> None:
        code, failures = self.reason_failures("A2A: listing is covered by the registry page of the CLI reference")
        self.assertEqual(code, gate.EXIT_FAIL)
        self.assertEqual(failures, ["exclusion for cli_verb agents list: unknown reason class `A2A`", N3_UNLISTED])

    def test_long_reason_is_bounded(self) -> None:
        reason = "not-a2a: " + " ".join(f"word{i}" for i in range(N3_LONG_REASON_WORDS)) + " " + "z" * 50_000
        self.assertGreater(len(reason), 100_000)
        started = time.monotonic()
        code, failures = self.reason_failures(reason)
        self.assertLess(time.monotonic() - started, SCALE_CEILING_SECS)
        self.assertEqual(failures, [N3_RUN, N3_UNLISTED])


class ClassBVisibility(FixtureCase):
    """Class B: only what a reader sees counts as documented."""

    def mutate_doc(self, old: str, new: str) -> None:
        self.tree.replace("docs/a2a/ref.md", old, new)

    def test_broken_section_forms(self) -> None:
        notify = section("ai-memory notify", OP)
        cases = {
            "backtick fence": ("```text\n" + notify + "```\n", "cli_verb notify: no rendered section"),
            "tilde fence": ("~~~\n" + notify + "~~~\n", "cli_verb notify: no rendered section"),
            "long fence": ("````md\n```\n" + notify + "````\n", "cli_verb notify: no rendered section"),
            "html comment": ("<!--\n" + notify + "-->\n", "cli_verb notify: no rendered section"),
            "two keys in one heading": (
                notify.replace("### `ai-memory notify`", "### `ai-memory notify` and `ai-memory inbox`"),
                "cli_verb notify: no rendered section",
            ),
            "indented heading": (notify.replace("### ", "    ### ", 1), "cli_verb notify: no rendered section"),
            "empty label body": (
                notify.replace("**Errors**: text", "**Errors**:\n\n<!-- src: src/lib.rs:1 -->\n"),
                "cli_verb notify: label Errors has no text",
            ),
            "missing label": (notify.replace("**Auth**: text\n", ""), "cli_verb notify: section lacks label Auth"),
            "no src reference": (
                notify.replace("<!-- src: src/lib.rs:2 -->", ""),
                "cli_verb notify: section lacks a <!-- src: file:line --> reference",
            ),
            "src file missing": (
                notify.replace("src/lib.rs:2", "src/does/not/exist.rs:9"),
                "cli_verb notify: src reference src/does/not/exist.rs:9 names a missing file",
            ),
            "src line past end": (
                notify.replace("src/lib.rs:2", "src/lib.rs:999999"),
                "cli_verb notify: src reference src/lib.rs:999999 is outside the file (4 lines)",
            ),
            "src line zero": (
                notify.replace("src/lib.rs:2", "src/lib.rs:0"),
                "cli_verb notify: src reference src/lib.rs:0 is outside the file (4 lines)",
            ),
            "src path escapes root": (
                notify.replace("src/lib.rs:2", "../outside.rs:1"),
                "cli_verb notify: src reference ../outside.rs:1 leaves the repository",
            ),
        }
        for name, (replacement, expected) in cases.items():
            with self.subTest(form=name):
                tree = Tree()
                try:
                    tree.replace("docs/a2a/ref.md", notify, replacement)
                    code, failures, _ = tree.run()
                    self.assertEqual(code, gate.EXIT_FAIL, failures)
                    self.assertIn(expected, failures)
                finally:
                    tree.close()

    def test_duplicate_heading_is_refused(self) -> None:
        self.tree.append("docs/a2a/ref.md", section("ai-memory notify", OP))
        code, failures, _summary = self.tree.run()
        self.assertEqual(code, gate.EXIT_FAIL, failures)
        twice = [f for f in failures if f.startswith("cli_verb notify: documented twice (ref.md:")]
        self.assertEqual(len(twice), 1, failures)
        self.assertRegex(twice[0], r"^cli_verb notify: documented twice \(ref\.md:\d+ and ref\.md:\d+\)$")

    def test_missing_html_anchor(self) -> None:
        self.tree.write("docs/a2a/ref.html", fixture_html(FIXTURE_ANCHORS[1:]))
        self.assert_fails_with("mcp_tool memory_notify: ref.html has no anchor id=\"memory_notify\"")

    def test_missing_html_page(self) -> None:
        (self.tree.root / "docs/a2a/ref.html").unlink()
        self.assert_fails_with("ref.md: rendered page ref.html is missing")

    def test_front_matter_is_not_content(self) -> None:
        self.tree.write("docs/a2a/ref.md", "---\npublished: false\n---\n" + FIXTURE_DOC)
        code, failures, _ = self.tree.run()
        self.assertEqual(failures, [])

    def test_markdown_link_targets(self) -> None:
        self.tree.append("docs/a2a/ref.md", "See [x](missing.md) and [y](ref.md#no-such-anchor) and [z](#memory_notify).\n")
        code, failures, _ = self.tree.run()
        self.assertIn("ref.md: link target missing.md does not exist", failures)
        self.assertIn("ref.md: link ref.md#no-such-anchor names no heading in ref.md", failures)
        self.assertEqual(len([f for f in failures if "link" in f]), 2, failures)

    def test_html_link_targets(self) -> None:
        self.tree.write(
            "docs/a2a/ref.html",
            fixture_html().replace("</body>", '<a href="gone.html">g</a><a href="ref.html#nope">n</a></body>'),
        )
        code, failures, _ = self.tree.run()
        self.assertIn("ref.html: link target gone.html does not exist", failures)
        self.assertIn("ref.html: link ref.html#nope names no id in ref.html", failures)

    def test_hundred_thousand_line_doc_is_linear(self) -> None:
        filler = "plain prose line\n" * BIG_DOC_LINES
        self.tree.append("docs/a2a/ref.md", filler)
        started = time.monotonic()
        code, failures, _ = self.tree.run()
        elapsed = time.monotonic() - started
        self.assertEqual(failures, [])
        self.assertLess(elapsed, SCALE_CEILING_SECS)

    def test_forty_thousand_heading_doc_is_linear(self) -> None:
        headings = "".join(f"### `filler_{n}`\n\ntext\n\n" for n in range(BIG_DOC_HEADINGS))
        self.tree.append("docs/a2a/ref.md", headings)
        started = time.monotonic()
        code, failures, _ = self.tree.run()
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, SCALE_CEILING_SECS)

    def test_long_whitespace_exclusion_line_is_linear(self) -> None:
        self.tree.append("docs/a2a/EXCLUSIONS.txt", "cli_verb x" + " " * LONG_SPACE_RUN + "y\n")
        started = time.monotonic()
        code, failures, _ = self.tree.run()
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, SCALE_CEILING_SECS)
        self.assertEqual(code, gate.EXIT_FAIL)


class ClassCParameterTables(FixtureCase):
    """Class C: MCP parameter tables match the request struct."""

    def test_missing_parameter_row(self) -> None:
        self.tree.replace("docs/a2a/ref.md", "| `tier` | string | no | Tier. |\n", "")
        self.assert_fails_with("mcp_tool memory_notify: parameter table lacks source fields tier")

    def test_extra_parameter_row(self) -> None:
        self.tree.replace(
            "docs/a2a/ref.md", "| `tier` | string | no | Tier. |\n",
            "| `tier` | string | no | Tier. |\n| `ghost` | string | no | Not real. |\n",
        )
        self.assert_fails_with("mcp_tool memory_notify: parameter table names fields not in source: ghost")

    def test_required_field_documented_optional(self) -> None:
        self.tree.replace("docs/a2a/ref.md", "| `target_agent_id` | string | yes |", "| `target_agent_id` | string | no |")
        self.assert_fails_with("mcp_tool memory_notify.target_agent_id: the schema requires it but the table says `no`")

    def test_optional_field_documented_required(self) -> None:
        self.tree.replace("docs/a2a/ref.md", "| `tier` | string | no |", "| `tier` | string | yes |")
        self.assert_fails_with("mcp_tool memory_notify.tier: the schema makes it optional but the table says `yes`")

    def test_handler_required_needs_a_source_check(self) -> None:
        self.tree.replace("docs/a2a/ref.md", "| `tier` | string | no |", "| `tier` | string | yes (handler) |")
        self.assert_fails_with(
            "mcp_tool memory_notify.tier: the table says `yes (handler)` but the tool source has no required check for it"
        )

    def test_handler_required_field_documented_optional(self) -> None:
        self.tree.replace("docs/a2a/ref.md", "| `namespace` | string | yes (handler) |", "| `namespace` | string | no |")
        self.assert_fails_with(
            "mcp_tool memory_notify.namespace: the handler refuses a missing value but the table says `no`"
        )

    def test_check_in_another_tools_handler_does_not_count(self) -> None:
        # A required check in a different tool's handler of the same file is not
        # this tool's rule: `tier` stays optional for memory_notify.
        self.tree.append(
            "src/mcp/tools/notify.rs",
            "pub fn handle_inbox(params: &Value) -> Result<Value, String> {\n"
            "    let t = crate::mcp::param_guard::require_str(params, param_names::TIER)?;\n"
            "    Ok(t)\n}\n",
        )
        code, failures, _summary = self.tree.run()
        self.assertEqual(failures, [])
        self.assertEqual(code, gate.EXIT_OK)

    def test_check_in_another_tools_handler_does_not_prove_yes_handler(self) -> None:
        self.tree.append(
            "src/mcp/tools/notify.rs",
            "pub fn handle_inbox(params: &Value) -> Result<Value, String> {\n"
            "    let t = crate::mcp::param_guard::require_str(params, param_names::TIER)?;\n"
            "    Ok(t)\n}\n",
        )
        self.tree.replace("docs/a2a/ref.md", "| `tier` | string | no |", "| `tier` | string | yes (handler) |")
        self.assert_fails_with(
            "mcp_tool memory_notify.tier: the table says `yes (handler)` but the tool source has no required check for it"
        )

    def test_check_in_a_helper_the_handler_calls_counts(self) -> None:
        self.tree.replace(
            "src/mcp/tools/notify.rs",
            "    let ns = crate::mcp::param_guard::require_str(params, param_names::NAMESPACE)?;\n",
            "    let ns = parse_ns(params)?;\n",
        )
        self.tree.append(
            "src/mcp/tools/notify.rs",
            "fn parse_ns(params: &Value) -> Result<Value, String> {\n"
            "    crate::mcp::param_guard::require_str(params, param_names::NAMESPACE)\n}\n",
        )
        code, failures, _summary = self.tree.run()
        self.assertEqual(failures, [])
        self.assertEqual(code, gate.EXIT_OK)
        self.tree.replace("docs/a2a/ref.md", "| `namespace` | string | yes (handler) |", "| `namespace` | string | no |")
        self.assert_fails_with(
            "mcp_tool memory_notify.namespace: the handler refuses a missing value but the table says `no`"
        )


class RealTreeTest(unittest.TestCase):
    def test_real_tree_passes(self) -> None:
        code, failures, summary = gate.run(ROOT)
        self.assertEqual(failures, [])
        self.assertEqual(code, gate.EXIT_OK)
        self.assertRegex(summary, r"unclassified=0$")

    def test_real_tree_holds_the_items_reviewers_found_missing(self) -> None:
        manifest = {item.label() for item in gate.parse_manifest(ROOT / gate.MANIFEST_REL)}
        expected = {
            "mcp_tool memory_session_start",
            "http_route POST /api/v1/session/start",
            "cli_verb recover-previous-session",
            "cli_verb boot",
            "cli_verb wrap",
            "cli_verb agents register",
            "cli_verb agents list",
            "cli_verb identity",
            "cli_verb keys",
            "env_var AI_MEMORY_WAKE_AGENT_ID",
            "env_var AI_MEMORY_WAKE_DIGEST",
            "env_var AI_MEMORY_WAKE_HUB_ID",
            "env_var AI_MEMORY_WAKE_INBOX_COUNT",
            "env_var AI_MEMORY_WAKE_INBOX_ROW_ID",
            "env_var AI_MEMORY_WAKE_MISSED",
            "env_var AI_MEMORY_WAKE_NAMESPACE",
            "env_var AI_MEMORY_WAKE_PENDING",
            "env_var AI_MEMORY_WAKE_REASON",
            "env_var AI_MEMORY_WAKE_SENDER",
            "env_var AI_MEMORY_WAKE_SEQ",
        }
        self.assertEqual(expected - manifest, set())

    def test_real_tree_has_configuration_page(self) -> None:
        self.assertTrue((ROOT / "docs/a2a/configuration.md").is_file())
        self.assertTrue((ROOT / "docs/a2a/configuration.html").is_file())


if __name__ == "__main__":
    unittest.main()
