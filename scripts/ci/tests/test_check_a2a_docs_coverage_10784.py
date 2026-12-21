"""Tests for scripts/check_a2a_docs_coverage.py (issue #10784).

Every expected set below is written out by hand. None is computed from the
gate's own parser. Mutant tests build a small fixture tree, break one thing
and assert the exact failure line.
"""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SCRATCH = ROOT / ".local-runs"
GATE_PATH = ROOT / "scripts" / "check_a2a_docs_coverage.py"

spec = importlib.util.spec_from_file_location("check_a2a_docs_coverage", GATE_PATH)
assert spec is not None and spec.loader is not None
gate = importlib.util.module_from_spec(spec)
# The gate defines dataclasses, which need the module registered by name.
import sys  # noqa: E402

sys.modules["check_a2a_docs_coverage"] = gate
spec.loader.exec_module(gate)

REAL_TOOLS = {
    "memory_action_add_edge", "memory_action_create", "memory_action_edges",
    "memory_action_frontier", "memory_action_get", "memory_action_list",
    "memory_action_next", "memory_action_transition", "memory_agent_list",
    "memory_agent_register", "memory_capture_turn", "memory_check_agent_action",
    "memory_checkpoint_create", "memory_checkpoint_query",
    "memory_checkpoint_resolve", "memory_checkpoint_verify", "memory_inbox",
    "memory_lease_acquire", "memory_lease_get", "memory_lease_release",
    "memory_lease_renew", "memory_list_subscriptions", "memory_notify",
    "memory_pending_approve", "memory_pending_list", "memory_pending_reject",
    "memory_quota_status", "memory_routine_create", "memory_routine_freeze",
    "memory_routine_list", "memory_routine_run", "memory_routine_status",
    "memory_share", "memory_signal_ack", "memory_signal_inbox",
    "memory_signal_read", "memory_signal_send", "memory_signal_thread",
    "memory_subscribe", "memory_subscription_dlq_list",
    "memory_subscription_replay", "memory_swarm_rewind", "memory_unsubscribe",
}
REAL_ROUTES = {
    "DELETE /api/v1/subscriptions",
    "GET /.well-known/agent-card.json",
    "GET /api/v1/agents",
    "GET /api/v1/approvals/stream",
    "GET /api/v1/inbox",
    "GET /api/v1/inbox/stream",
    "GET /api/v1/pending",
    "GET /api/v1/subscriptions",
    "GET /api/v1/sync/since",
    "POST /api/v1/a2a",
    "POST /api/v1/actions/{id}/transition",
    "POST /api/v1/agents",
    "POST /api/v1/agents/{id}/api-key",
    "POST /api/v1/agents/{id}/api-key/revoke",
    "POST /api/v1/agents/{id}/pubkey/challenge",
    "POST /api/v1/approvals/{pending_id}",
    "POST /api/v1/capture_turn",
    "POST /api/v1/checkpoints/{id}/resolve",
    "POST /api/v1/memory_check_agent_action",
    "POST /api/v1/memory_subscription_dlq_list",
    "POST /api/v1/memory_subscription_replay",
    "POST /api/v1/memory_swarm_rewind",
    "POST /api/v1/notify",
    "POST /api/v1/pending/{id}/approve",
    "POST /api/v1/pending/{id}/reject",
    "POST /api/v1/quota/status",
    "POST /api/v1/share",
    "POST /api/v1/signals",
    "POST /api/v1/subscriptions",
    "POST /api/v1/sync/push",
    "PUT /api/v1/agents/{id}/pubkey",
}
REAL_VERBS = {
    "agents", "capture-turn", "identity", "inbox", "keys", "list-subscriptions",
    "notify", "pending", "quota-status", "share", "subscribe",
    "subscription-dlq-list", "subscription-replay", "swarm-rewind", "sync",
    "sync-daemon", "unsubscribe", "wake-hub", "wake-listen", "watch",
}

REGISTRY_SRC = """\
pub mod tool_names {
    pub const MEMORY_NOTIFY: &str = "memory_notify";
    pub const MEMORY_LEASE_GET: &str = "memory_lease_get";
    pub const MEMORY_STORE: &str = "memory_store";
}
"""
ROUTES_SRC = """\
pub const NOTIFY: &str = "/api/v1/notify";
pub const SUBSCRIPTIONS: &str = "/api/v1/subscriptions";
pub const MEMORIES: &str = "/api/v1/memories";
pub const AGENT_CARD: &str = "/.well-known/agent-card.json";
"""
ROUTER_SRC = """\
// .route(handlers::routes::GHOST, post(handlers::ghost)) in a comment is ignored
fn router() {
    Router::new()
        .route(handlers::routes::NOTIFY, post(handlers::notify))
        .route(
            handlers::routes::SUBSCRIPTIONS,
            get(handlers::list_subscriptions).delete(handlers::unsubscribe),
        )
        .route(handlers::routes::MEMORIES, post(handlers::create_memory))
        .route(handlers::routes::AGENT_CARD, get(handlers::agent_card))
}
"""
COMMAND_SRC = """\
pub enum Command {
    /// Doc mentioning {braces} and (parens.
    Notify(NotifyArgs),
    /// Wake hub.
    WakeHub {
        #[arg(long)]
        socket: String,
    },
    #[command(name = "inbox")]
    InboxCmd(InboxArgs),
    Store(StoreArgs),
}
"""
DOC_TEMPLATE = """\
## Section

### `{key}`

<!-- src: src/x.rs:1 -->

**Purpose** text.
**Parameters** text.
**Request** text.
**Response** text.
**Errors** text.
**Auth** text.
"""
FIXTURE_ITEMS = {
    ("mcp_tool", "memory_notify"): "memory_notify",
    ("mcp_tool", "memory_lease_get"): "memory_lease_get",
    ("http_route", "POST /api/v1/notify"): "POST /api/v1/notify",
    ("http_route", "GET /api/v1/subscriptions"): "GET /api/v1/subscriptions",
    ("http_route", "DELETE /api/v1/subscriptions"): "DELETE /api/v1/subscriptions",
    ("http_route", "GET /.well-known/agent-card.json"): "GET /.well-known/agent-card.json",
    ("cli_verb", "notify"): "ai-memory notify",
    ("cli_verb", "wake-hub"): "ai-memory wake-hub",
    ("cli_verb", "inbox"): "ai-memory inbox",
}


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def build_fixture(root: Path) -> None:
    write(root / gate.REGISTRY_REL, REGISTRY_SRC)
    write(root / gate.ROUTES_REL, ROUTES_SRC)
    write(root / gate.ROUTER_REL, ROUTER_SRC)
    write(root / gate.COMMAND_REL, COMMAND_SRC)
    manifest = "# fixture\n" + "".join(f"{k} {n}\n" for (k, n) in FIXTURE_ITEMS)
    write(root / gate.MANIFEST_REL, manifest)
    docs = "\n".join(DOC_TEMPLATE.format(key=key) for key in FIXTURE_ITEMS.values())
    write(root / "docs/a2a/reference.md", "# Reference\n\n" + docs)


class FixtureCase(unittest.TestCase):
    def setUp(self) -> None:
        SCRATCH.mkdir(parents=True, exist_ok=True)
        self._tmp = tempfile.TemporaryDirectory(prefix="a2a-docs-10784-", dir=SCRATCH)
        self.root = Path(self._tmp.name)
        build_fixture(self.root)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def run_gate(self) -> tuple[int, list[str], str]:
        return gate.run(self.root)


class DerivationTests(FixtureCase):
    def test_tools_are_exactly_the_registry_constants(self) -> None:
        names = {i.name for i in gate.derive_tools(self.root)}
        self.assertEqual(names, {"memory_notify", "memory_lease_get", "memory_store"})

    def test_routes_join_constants_to_methods_including_chained(self) -> None:
        names = {i.name for i in gate.derive_routes(self.root)}
        self.assertEqual(
            names,
            {
                "POST /api/v1/notify",
                "GET /api/v1/subscriptions",
                "DELETE /api/v1/subscriptions",
                "POST /api/v1/memories",
                "GET /.well-known/agent-card.json",
            },
        )

    def test_cli_verbs_are_kebab_variants_with_name_override(self) -> None:
        names = {i.name for i in gate.derive_cli(self.root)}
        self.assertEqual(names, {"notify", "wake-hub", "inbox", "store"})

    def test_family_filter_drops_non_a2a_items(self) -> None:
        fam = {(i.kind, i.name) for i in gate.family_items(gate.derive_source(self.root))}
        self.assertEqual(fam, set(FIXTURE_ITEMS))


class GateBehaviourTests(FixtureCase):
    def test_clean_fixture_passes_with_equal_counts(self) -> None:
        code, failures, summary = self.run_gate()
        self.assertEqual((code, failures), (0, []))
        self.assertIn("manifest=9 documented=9", summary)

    def test_mutant_tool_removed_from_docs(self) -> None:
        doc = self.root / "docs/a2a/reference.md"
        text = doc.read_text()
        doc.write_text(text.replace("### `memory_lease_get`", "### lease get"))
        code, failures, _ = self.run_gate()
        self.assertEqual(code, 1)
        self.assertEqual(
            failures,
            ["no documented section for mcp_tool memory_lease_get (heading with `memory_lease_get`)"],
        )

    def test_mutant_new_tool_constant_in_registry(self) -> None:
        reg = self.root / gate.REGISTRY_REL
        reg.write_text(
            reg.read_text().replace(
                "}\n", '    pub const MEMORY_SIGNAL_SEND: &str = "memory_signal_send";\n}\n'
            )
        )
        code, failures, _ = self.run_gate()
        self.assertEqual(code, 1)
        self.assertEqual(
            failures, ["source item not in manifest or exclusions: mcp_tool memory_signal_send"]
        )

    def test_mutant_route_renamed(self) -> None:
        routes = self.root / gate.ROUTES_REL
        routes.write_text(routes.read_text().replace("/api/v1/notify", "/api/v1/notify2"))
        code, failures, _ = self.run_gate()
        self.assertEqual(code, 1)
        self.assertEqual(
            failures,
            [
                "source item not in manifest or exclusions: http_route POST /api/v1/notify2",
                "manifest item not in source: http_route POST /api/v1/notify",
            ],
        )

    def test_exclusion_with_reason_clears_a_new_item(self) -> None:
        reg = self.root / gate.REGISTRY_REL
        reg.write_text(
            reg.read_text().replace(
                "}\n", '    pub const MEMORY_SIGNAL_SEND: &str = "memory_signal_send";\n}\n'
            )
        )
        man = self.root / gate.MANIFEST_REL
        man.write_text(man.read_text() + "exclude mcp_tool memory_signal_send -- internal only\n")
        code, failures, summary = self.run_gate()
        self.assertEqual((code, failures), (0, []))
        self.assertIn("excluded=1", summary)

    def test_exclusion_without_reason_is_a_usage_error(self) -> None:
        man = self.root / gate.MANIFEST_REL
        man.write_text(man.read_text() + "exclude mcp_tool memory_signal_send\n")
        with self.assertRaises(gate.GateError):
            self.run_gate()

    def test_item_in_manifest_and_exclusions_fails(self) -> None:
        man = self.root / gate.MANIFEST_REL
        man.write_text(man.read_text() + "exclude mcp_tool memory_notify -- both\n")
        code, failures, _ = self.run_gate()
        self.assertEqual(code, 1)
        self.assertEqual(failures, ["item both in manifest and exclusions: mcp_tool memory_notify"])

    def test_section_missing_a_label_fails(self) -> None:
        doc = self.root / "docs/a2a/reference.md"
        text = doc.read_text()
        head, _, tail = text.partition("### `memory_notify`")
        tail = tail.replace("**Errors** text.\n", "", 1)
        doc.write_text(head + "### `memory_notify`" + tail)
        code, failures, _ = self.run_gate()
        self.assertEqual(code, 1)
        self.assertEqual(failures, ["mcp_tool memory_notify: section lacks labels Errors"])

    def test_section_missing_src_comment_fails(self) -> None:
        doc = self.root / "docs/a2a/reference.md"
        head, _, tail = doc.read_text().partition("### `ai-memory inbox`")
        doc.write_text(head + "### `ai-memory inbox`" + tail.replace("<!-- src: src/x.rs:1 -->", "", 1))
        code, failures, _ = self.run_gate()
        self.assertEqual(code, 1)
        self.assertEqual(
            failures, ["cli_verb inbox: section lacks a <!-- src: file:line --> comment"]
        )

    def test_heading_inside_code_fence_does_not_count(self) -> None:
        write(
            self.root / "docs/a2a/reference.md",
            "# Ref\n\n```\n### `memory_notify`\n```\n",
        )
        code, failures, _ = self.run_gate()
        self.assertEqual(code, 1)
        self.assertEqual(len(failures), 9)

    def test_helper_dir_absent_passes_and_present_is_covered(self) -> None:
        self.assertEqual(self.run_gate()[0], 0)
        write(self.root / "tools/a2a/a2a_send.py", '"""x"""\n')
        write(self.root / "tools/a2a/_private.py", '"""x"""\n')
        write(self.root / "tools/a2a/test_a2a_send.py", '"""x"""\n')
        code, failures, _ = self.run_gate()
        self.assertEqual(code, 1)
        self.assertEqual(
            failures, ["source item not in manifest or exclusions: helper_tool a2a_send"]
        )

    def test_helper_documented_via_manifest_passes(self) -> None:
        write(self.root / "tools/a2a/a2a_send.py", '"""x"""\n')
        man = self.root / gate.MANIFEST_REL
        man.write_text(man.read_text() + "helper_tool a2a_send\n")
        doc = self.root / "docs/a2a/helpers.md"
        write(doc, "# H\n\n" + DOC_TEMPLATE.format(key="a2a_send"))
        code, failures, summary = self.run_gate()
        self.assertEqual((code, failures), (0, []))
        self.assertIn("manifest=10 documented=10", summary)

    def test_unreadable_source_is_a_usage_error(self) -> None:
        (self.root / gate.REGISTRY_REL).unlink()
        self.assertEqual(gate.main(["--root", str(self.root)]), gate.EXIT_USAGE)

    def test_empty_registry_fails_closed(self) -> None:
        write(self.root / gate.REGISTRY_REL, "pub mod tool_names {}\n")
        self.assertEqual(gate.main(["--root", str(self.root)]), gate.EXIT_USAGE)


class RealTreeTests(unittest.TestCase):
    def test_real_tree_surface_matches_hand_written_sets(self) -> None:
        fam = gate.family_items(gate.derive_source(ROOT))
        self.assertEqual({i.name for i in fam if i.kind == "mcp_tool"}, REAL_TOOLS)
        self.assertEqual({i.name for i in fam if i.kind == "http_route"}, REAL_ROUTES)
        self.assertEqual({i.name for i in fam if i.kind == "cli_verb"}, REAL_VERBS)

    def test_real_manifest_lists_the_hand_written_sets(self) -> None:
        manifest, _ = gate.parse_manifest(ROOT / gate.MANIFEST_REL)
        expected = (
            {("mcp_tool", n) for n in REAL_TOOLS}
            | {("http_route", n) for n in REAL_ROUTES}
            | {("cli_verb", n) for n in REAL_VERBS}
        )
        got = {(i.kind, i.name) for i in manifest if i.kind != "helper_tool"}
        self.assertEqual(got, expected)

    def test_real_tree_gate_passes(self) -> None:
        code, failures, summary = gate.run(ROOT)
        self.assertEqual(failures[:5], [])
        self.assertEqual(code, 0, summary)


if __name__ == "__main__":
    unittest.main()
