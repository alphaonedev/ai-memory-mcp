// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Tool registry: canonical `registered_tools()` catalog.

pub use super::tool_schema::{RegisteredTool, tool_names};

/// v0.7.0 #972 D1.6 (#987) — canonical iterator over every
/// `McpTool`-impl in the codebase. Each entry pairs the tool with a
/// closure that derives its catalog row via [`RegisteredTool::of`].
///
/// **One row per tool. Adding a tool = adding ONE line here + an impl
/// in the per-tool module.** That's the post-D1.6 contract — see the
/// "New MCP tool" recipe in `CLAUDE.md`.
///
/// Order matches the pre-D1.6 `tool_definitions()` macro order so
/// callers that iterate the wire array see the same sequence they
/// saw before the migration.
///
/// DOC-8 (med/low review batch) — counting discipline. A naive
/// `grep -c 'RegisteredTool::of' src/mcp/registry.rs` over-counts
/// because some tools (`offload::DerefTool`,
/// `offload::OffloadTool`, sibling re-exports) appear in multiple
/// register-call sites. The authoritative tool-count is the count
/// of **unique `<crate::mcp::*>` paths** under the `RegisteredTool::of`
/// invocations, pinned by
/// [`crate::profile::Profile::full().expected_tool_count()`]. The raw
/// `grep -c` count is structurally cosmetic; reach for the
/// `Profile::*().expected_tool_count()` assertion when counting.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn registered_tools() -> Vec<RegisteredTool> {
    // ORDER MUST MATCH THE PRE-D1.6 `tool_definitions()` macro order
    // so callers iterating the wire array see the same sequence they
    // saw before the migration. Re-ordering is allowed at the wire
    // form (the JSON output) but pinning it here keeps the snapshot
    // regression test (Phase 4) trivial — any future reorder shows up
    // as a single diff hunk in this file, not as a full-profile
    // reshuffle in the wire snapshot.
    vec![
        RegisteredTool::of::<crate::mcp::store::StoreTool>(),
        RegisteredTool::of::<crate::mcp::recall::RecallTool>(),
        RegisteredTool::of::<crate::mcp::recall_observations::RecallObservationsTool>(),
        RegisteredTool::of::<crate::mcp::search::SearchTool>(),
        RegisteredTool::of::<crate::mcp::list::ListTool>(),
        RegisteredTool::of::<crate::mcp::load_family::LoadFamilyTool>(),
        RegisteredTool::of::<crate::mcp::load_family::SmartLoadTool>(),
        RegisteredTool::of::<crate::mcp::get_taxonomy::GetTaxonomyTool>(),
        RegisteredTool::of::<crate::mcp::check_duplicate::CheckDuplicateTool>(),
        RegisteredTool::of::<crate::mcp::entity_register::EntityRegisterTool>(),
        RegisteredTool::of::<crate::mcp::entity_get_by_alias::EntityGetByAliasTool>(),
        RegisteredTool::of::<crate::mcp::kg_timeline::KgTimelineTool>(),
        RegisteredTool::of::<crate::mcp::kg_invalidate::KgInvalidateTool>(),
        RegisteredTool::of::<crate::mcp::kg_query::KgQueryTool>(),
        RegisteredTool::of::<crate::mcp::find_paths::FindPathsTool>(),
        // v0.9.0 G13-mem (#1859) — derivation lineage-DAG walk
        // (ancestors/descendants over derived_from/reflects_on/derives_from).
        RegisteredTool::of::<crate::mcp::lineage::LineageTool>(),
        RegisteredTool::of::<crate::mcp::delete::DeleteTool>(),
        RegisteredTool::of::<crate::mcp::promote::PromoteTool>(),
        RegisteredTool::of::<crate::mcp::forget::ForgetTool>(),
        RegisteredTool::of::<crate::mcp::forget::StatsTool>(),
        RegisteredTool::of::<crate::mcp::update::UpdateTool>(),
        RegisteredTool::of::<crate::mcp::get::GetTool>(),
        RegisteredTool::of::<crate::mcp::link::LinkTool>(),
        RegisteredTool::of::<crate::mcp::link::GetLinksTool>(),
        RegisteredTool::of::<crate::mcp::verify::VerifyTool>(),
        RegisteredTool::of::<crate::mcp::replay::ReplayTool>(),
        RegisteredTool::of::<crate::mcp::reflect::ReflectTool>(),
        RegisteredTool::of::<crate::mcp::export_reflection::ExportReflectionTool>(),
        RegisteredTool::of::<crate::mcp::persona::PersonaTool>(),
        RegisteredTool::of::<crate::mcp::persona::PersonaGenerateTool>(),
        RegisteredTool::of::<crate::mcp::reflection_origin::ReflectionOriginTool>(),
        RegisteredTool::of::<crate::mcp::dependents_of_invalidated::DependentsOfInvalidatedTool>(),
        // v1.0.0 #3322 (#3266 MVG) — atomic, resumable cascade rewind.
        RegisteredTool::of::<crate::mcp::swarm_rewind::SwarmRewindTool>(),
        // #10646 G-03b — multi-writer / distinct-model corroboration gate.
        RegisteredTool::of::<crate::mcp::corroborate::CorroborateTool>(),
        // v1.0.0 #3323 (G-12) — read-only live cost observability.
        RegisteredTool::of::<crate::mcp::cost::CostTool>(),
        RegisteredTool::of::<crate::mcp::consolidate::ConsolidateTool>(),
        RegisteredTool::of::<crate::mcp::ingest_multistep::IngestMultistepTool>(),
        RegisteredTool::of::<crate::mcp::atomise::AtomiseTool>(),
        RegisteredTool::of::<crate::mcp::share::ShareTool>(),
        // v0.8.0 Pillar 1 (#1709) — coordination-action create/get +
        // transition/list/add_edge/edges (the full DAG surface).
        RegisteredTool::of::<crate::mcp::action::ActionCreateTool>(),
        RegisteredTool::of::<crate::mcp::action::ActionGetTool>(),
        RegisteredTool::of::<crate::mcp::action::ActionTransitionTool>(),
        RegisteredTool::of::<crate::mcp::action::ActionListTool>(),
        RegisteredTool::of::<crate::mcp::action::ActionAddEdgeTool>(),
        RegisteredTool::of::<crate::mcp::action::ActionEdgesTool>(),
        // v0.8.0 Pillar 1 (#1709 §11.4) — the FRONTIER surface: ranked
        // unblocked actions + the single next action to pick up.
        RegisteredTool::of::<crate::mcp::action::ActionFrontierTool>(),
        RegisteredTool::of::<crate::mcp::action::ActionNextTool>(),
        // v0.8.0 Pillar 1 (#1709) — coordination LEASE surface
        // (acquire/renew/release/get) over the `crate::actions` substrate.
        RegisteredTool::of::<crate::mcp::action::LeaseAcquireTool>(),
        RegisteredTool::of::<crate::mcp::action::LeaseRenewTool>(),
        RegisteredTool::of::<crate::mcp::action::LeaseReleaseTool>(),
        RegisteredTool::of::<crate::mcp::action::LeaseGetTool>(),
        // v0.8.0 Pillar 1 (#1709) — signed-signal coordination surface
        // (send/read/inbox/thread/ack) over the `crate::signals` substrate.
        RegisteredTool::of::<crate::mcp::signal::SignalSendTool>(),
        RegisteredTool::of::<crate::mcp::signal::SignalReadTool>(),
        RegisteredTool::of::<crate::mcp::signal::SignalInboxTool>(),
        RegisteredTool::of::<crate::mcp::signal::SignalThreadTool>(),
        RegisteredTool::of::<crate::mcp::signal::SignalAckTool>(),
        // v0.8.0 Pillar 1 (#1709) — attested-checkpoint coordination surface
        // (create/resolve/query/verify) over the `crate::checkpoints` substrate.
        RegisteredTool::of::<crate::mcp::checkpoint::CheckpointCreateTool>(),
        RegisteredTool::of::<crate::mcp::checkpoint::CheckpointResolveTool>(),
        RegisteredTool::of::<crate::mcp::checkpoint::CheckpointQueryTool>(),
        RegisteredTool::of::<crate::mcp::checkpoint::CheckpointVerifyTool>(),
        // v0.8.0 Pillar 1 (#1709) — routine coordination surface
        // (create/freeze/run/status/list) over the `crate::routines` substrate.
        RegisteredTool::of::<crate::mcp::routine::RoutineCreateTool>(),
        RegisteredTool::of::<crate::mcp::routine::RoutineFreezeTool>(),
        RegisteredTool::of::<crate::mcp::routine::RoutineRunTool>(),
        RegisteredTool::of::<crate::mcp::routine::RoutineStatusTool>(),
        RegisteredTool::of::<crate::mcp::routine::RoutineListTool>(),
        RegisteredTool::of::<crate::mcp::calibrate_confidence::CalibrateConfidenceTool>(),
        RegisteredTool::of::<crate::mcp::capabilities::CapabilitiesTool>(),
        // v0.7.0 #1389 L4 — host-volunteered turn capture per RFC-0001.
        RegisteredTool::of::<crate::mcp::capture_turn::MemoryCaptureTurnTool>(),
        RegisteredTool::of::<crate::mcp::expand_query::ExpandQueryTool>(),
        RegisteredTool::of::<crate::mcp::auto_tag::AutoTagTool>(),
        RegisteredTool::of::<crate::mcp::detect_contradiction::DetectContradictionTool>(),
        RegisteredTool::of::<crate::mcp::archive::ArchiveListTool>(),
        RegisteredTool::of::<crate::mcp::archive::ArchiveRestoreTool>(),
        RegisteredTool::of::<crate::mcp::archive::ArchivePurgeTool>(),
        RegisteredTool::of::<crate::mcp::archive::ArchiveStatsTool>(),
        RegisteredTool::of::<crate::mcp::archive::GcTool>(),
        RegisteredTool::of::<crate::mcp::session_start::SessionStartTool>(),
        RegisteredTool::of::<crate::mcp::namespace::NamespaceSetStandardTool>(),
        RegisteredTool::of::<crate::mcp::namespace::NamespaceGetStandardTool>(),
        RegisteredTool::of::<crate::mcp::namespace::NamespaceClearStandardTool>(),
        RegisteredTool::of::<crate::mcp::pending::PendingListTool>(),
        RegisteredTool::of::<crate::mcp::pending::PendingApproveTool>(),
        RegisteredTool::of::<crate::mcp::pending::PendingRejectTool>(),
        RegisteredTool::of::<crate::mcp::agent::AgentRegisterTool>(),
        RegisteredTool::of::<crate::mcp::agent::AgentListTool>(),
        RegisteredTool::of::<crate::mcp::notify::NotifyTool>(),
        RegisteredTool::of::<crate::mcp::notify::InboxTool>(),
        RegisteredTool::of::<crate::mcp::subscribe::SubscribeTool>(),
        RegisteredTool::of::<crate::mcp::subscribe::UnsubscribeTool>(),
        RegisteredTool::of::<crate::mcp::subscribe::ListSubscriptionsTool>(),
        RegisteredTool::of::<crate::mcp::subscribe::SubscriptionReplayTool>(),
        RegisteredTool::of::<crate::mcp::pending::SubscriptionDlqListTool>(),
        RegisteredTool::of::<crate::mcp::quota_status::QuotaStatusTool>(),
        RegisteredTool::of::<crate::mcp::check_agent_action::CheckAgentActionTool>(),
        RegisteredTool::of::<crate::mcp::rule_list::RuleListTool>(),
        RegisteredTool::of::<crate::mcp::skill_register::SkillRegisterTool>(),
        RegisteredTool::of::<crate::mcp::skill_list::SkillListTool>(),
        RegisteredTool::of::<crate::mcp::skill_get::SkillGetTool>(),
        RegisteredTool::of::<crate::mcp::skill_resource::SkillResourceTool>(),
        RegisteredTool::of::<crate::mcp::skill_export::SkillExportTool>(),
        RegisteredTool::of::<crate::mcp::skill_promote::SkillPromoteFromReflectionTool>(),
        RegisteredTool::of::<crate::mcp::skill_retire::SkillRetireTool>(),
        RegisteredTool::of::<crate::mcp::skill_retire::SkillDeleteTool>(),
        RegisteredTool::of::<crate::mcp::skill_compositional_context::SkillCompositionalContextTool>(
        ),
        RegisteredTool::of::<crate::mcp::offload::OffloadTool>(),
        RegisteredTool::of::<crate::mcp::offload::DerefTool>(),
    ]
}
