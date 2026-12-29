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
/// of **unique `<crate::*>` paths** under the `RegisteredTool::of`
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
        RegisteredTool::of::<crate::tool_store::StoreTool>(),
        RegisteredTool::of::<crate::recall::RecallTool>(),
        RegisteredTool::of::<crate::recall_observations::RecallObservationsTool>(),
        RegisteredTool::of::<crate::search::SearchTool>(),
        RegisteredTool::of::<crate::list::ListTool>(),
        RegisteredTool::of::<crate::load_family::LoadFamilyTool>(),
        RegisteredTool::of::<crate::load_family::SmartLoadTool>(),
        RegisteredTool::of::<crate::get_taxonomy::GetTaxonomyTool>(),
        RegisteredTool::of::<crate::check_duplicate::CheckDuplicateTool>(),
        RegisteredTool::of::<crate::entity_register::EntityRegisterTool>(),
        RegisteredTool::of::<crate::entity_get_by_alias::EntityGetByAliasTool>(),
        RegisteredTool::of::<crate::kg_timeline::KgTimelineTool>(),
        RegisteredTool::of::<crate::kg_invalidate::KgInvalidateTool>(),
        RegisteredTool::of::<crate::kg_query::KgQueryTool>(),
        RegisteredTool::of::<crate::find_paths::FindPathsTool>(),
        // v0.9.0 G13-mem (#1859) — derivation lineage-DAG walk
        // (ancestors/descendants over derived_from/reflects_on/derives_from).
        RegisteredTool::of::<crate::lineage::LineageTool>(),
        RegisteredTool::of::<crate::delete::DeleteTool>(),
        RegisteredTool::of::<crate::promote::PromoteTool>(),
        RegisteredTool::of::<crate::forget::ForgetTool>(),
        RegisteredTool::of::<crate::forget::StatsTool>(),
        RegisteredTool::of::<crate::update::UpdateTool>(),
        RegisteredTool::of::<crate::get::GetTool>(),
        RegisteredTool::of::<crate::link::LinkTool>(),
        RegisteredTool::of::<crate::link::GetLinksTool>(),
        RegisteredTool::of::<crate::verify::VerifyTool>(),
        RegisteredTool::of::<crate::replay::ReplayTool>(),
        RegisteredTool::of::<crate::resolve::ResolveTool>(),
        RegisteredTool::of::<crate::reflect::ReflectTool>(),
        RegisteredTool::of::<crate::export_reflection::ExportReflectionTool>(),
        RegisteredTool::of::<crate::tool_persona::PersonaTool>(),
        RegisteredTool::of::<crate::tool_persona::PersonaGenerateTool>(),
        RegisteredTool::of::<crate::reflection_origin::ReflectionOriginTool>(),
        RegisteredTool::of::<crate::dependents_of_invalidated::DependentsOfInvalidatedTool>(),
        // v1.0.0 #3322 (#3266 MVG) — atomic, resumable cascade rewind.
        RegisteredTool::of::<crate::swarm_rewind::SwarmRewindTool>(),
        // #10646 G-03b — multi-writer / distinct-model corroboration gate.
        RegisteredTool::of::<crate::corroborate::CorroborateTool>(),
        // v1.0.0 #3323 (G-12) — read-only live cost observability.
        RegisteredTool::of::<crate::tool_cost::CostTool>(),
        RegisteredTool::of::<crate::consolidate::ConsolidateTool>(),
        RegisteredTool::of::<crate::ingest_multistep::IngestMultistepTool>(),
        RegisteredTool::of::<crate::atomise::AtomiseTool>(),
        RegisteredTool::of::<crate::share::ShareTool>(),
        // v0.8.0 Pillar 1 (#1709) — coordination-action create/get +
        // transition/list/add_edge/edges (the full DAG surface).
        RegisteredTool::of::<crate::action::ActionCreateTool>(),
        RegisteredTool::of::<crate::action::ActionGetTool>(),
        RegisteredTool::of::<crate::action::ActionTransitionTool>(),
        RegisteredTool::of::<crate::action::ActionListTool>(),
        RegisteredTool::of::<crate::action::ActionAddEdgeTool>(),
        RegisteredTool::of::<crate::action::ActionEdgesTool>(),
        // v0.8.0 Pillar 1 (#1709 §11.4) — the FRONTIER surface: ranked
        // unblocked actions + the single next action to pick up.
        RegisteredTool::of::<crate::action::ActionFrontierTool>(),
        RegisteredTool::of::<crate::action::ActionNextTool>(),
        // v0.8.0 Pillar 1 (#1709) — coordination LEASE surface
        // (acquire/renew/release/get) over the `crate::actions` substrate.
        RegisteredTool::of::<crate::action::LeaseAcquireTool>(),
        RegisteredTool::of::<crate::action::LeaseRenewTool>(),
        RegisteredTool::of::<crate::action::LeaseReleaseTool>(),
        RegisteredTool::of::<crate::action::LeaseGetTool>(),
        // v0.8.0 Pillar 1 (#1709) — signed-signal coordination surface
        // (send/read/inbox/thread/ack) over the `crate::signals` substrate.
        RegisteredTool::of::<crate::signal::SignalSendTool>(),
        RegisteredTool::of::<crate::signal::SignalReadTool>(),
        RegisteredTool::of::<crate::signal::SignalInboxTool>(),
        RegisteredTool::of::<crate::signal::SignalThreadTool>(),
        RegisteredTool::of::<crate::signal::SignalAckTool>(),
        // v0.8.0 Pillar 1 (#1709) — attested-checkpoint coordination surface
        // (create/resolve/query/verify) over the `crate::checkpoints` substrate.
        RegisteredTool::of::<crate::checkpoint::CheckpointCreateTool>(),
        RegisteredTool::of::<crate::checkpoint::CheckpointResolveTool>(),
        RegisteredTool::of::<crate::checkpoint::CheckpointQueryTool>(),
        RegisteredTool::of::<crate::checkpoint::CheckpointVerifyTool>(),
        // v0.8.0 Pillar 1 (#1709) — routine coordination surface
        // (create/freeze/run/status/list) over the `crate::routines` substrate.
        RegisteredTool::of::<crate::routine::RoutineCreateTool>(),
        RegisteredTool::of::<crate::routine::RoutineFreezeTool>(),
        RegisteredTool::of::<crate::routine::RoutineRunTool>(),
        RegisteredTool::of::<crate::routine::RoutineStatusTool>(),
        RegisteredTool::of::<crate::routine::RoutineListTool>(),
        RegisteredTool::of::<crate::calibrate_confidence::CalibrateConfidenceTool>(),
        RegisteredTool::of::<crate::capabilities::CapabilitiesTool>(),
        // v0.7.0 #1389 L4 — host-volunteered turn capture per RFC-0001.
        RegisteredTool::of::<crate::capture_turn::MemoryCaptureTurnTool>(),
        RegisteredTool::of::<crate::expand_query::ExpandQueryTool>(),
        RegisteredTool::of::<crate::auto_tag::AutoTagTool>(),
        RegisteredTool::of::<crate::detect_contradiction::DetectContradictionTool>(),
        RegisteredTool::of::<crate::archive::ArchiveListTool>(),
        RegisteredTool::of::<crate::archive::ArchiveRestoreTool>(),
        RegisteredTool::of::<crate::archive::ArchivePurgeTool>(),
        RegisteredTool::of::<crate::archive::ArchiveStatsTool>(),
        RegisteredTool::of::<crate::archive::GcTool>(),
        RegisteredTool::of::<crate::session_start::SessionStartTool>(),
        RegisteredTool::of::<crate::namespace::NamespaceSetStandardTool>(),
        RegisteredTool::of::<crate::namespace::NamespaceGetStandardTool>(),
        RegisteredTool::of::<crate::namespace::NamespaceClearStandardTool>(),
        RegisteredTool::of::<crate::pending::PendingListTool>(),
        RegisteredTool::of::<crate::pending::PendingApproveTool>(),
        RegisteredTool::of::<crate::pending::PendingRejectTool>(),
        RegisteredTool::of::<crate::agent::AgentRegisterTool>(),
        RegisteredTool::of::<crate::agent::AgentListTool>(),
        RegisteredTool::of::<crate::notify::NotifyTool>(),
        RegisteredTool::of::<crate::notify::InboxTool>(),
        RegisteredTool::of::<crate::subscribe::SubscribeTool>(),
        RegisteredTool::of::<crate::subscribe::UnsubscribeTool>(),
        RegisteredTool::of::<crate::subscribe::ListSubscriptionsTool>(),
        RegisteredTool::of::<crate::subscribe::SubscriptionReplayTool>(),
        RegisteredTool::of::<crate::pending::SubscriptionDlqListTool>(),
        RegisteredTool::of::<crate::quota_status::QuotaStatusTool>(),
        RegisteredTool::of::<crate::check_agent_action::CheckAgentActionTool>(),
        RegisteredTool::of::<crate::rule_list::RuleListTool>(),
        RegisteredTool::of::<crate::skill_register::SkillRegisterTool>(),
        RegisteredTool::of::<crate::skill_list::SkillListTool>(),
        RegisteredTool::of::<crate::skill_get::SkillGetTool>(),
        RegisteredTool::of::<crate::skill_resource::SkillResourceTool>(),
        RegisteredTool::of::<crate::skill_export::SkillExportTool>(),
        RegisteredTool::of::<crate::skill_promote::SkillPromoteFromReflectionTool>(),
        RegisteredTool::of::<crate::skill_retire::SkillRetireTool>(),
        RegisteredTool::of::<crate::skill_retire::SkillDeleteTool>(),
        RegisteredTool::of::<crate::skill_compositional_context::SkillCompositionalContextTool>(),
        RegisteredTool::of::<crate::tool_offload::OffloadTool>(),
        RegisteredTool::of::<crate::tool_offload::DerefTool>(),
    ]
}
