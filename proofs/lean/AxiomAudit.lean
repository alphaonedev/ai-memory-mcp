-- Copyright 2026 AlphaOne LLC
-- SPDX-License-Identifier: Apache-2.0
--
-- Compiled Lean 4 Kernel Axiom Auditor (`#10874` / `#10882` 3x3 audit):
-- Imports `A2aTrustKernel` and `EcosystemTrustKernel`, verifies at compile time
-- via Lean's own `Lean.collectAxioms` that ALL 65 public theorems (20 A2A +
-- 45 Ecosystem across Pillars 1–17) exist, are unique, are theorems (not
-- axioms/opaques), contain zero unlisted axioms/opaques anywhere in either
-- module, and depend STRICTLY on subsets of `{propext, Classical.choice, Quot.sound}` —
-- ZERO `sorryAx`, ZERO custom axioms, ZERO `Lean.ofReduceBool` (`native_decide`),
-- ZERO `Lean.trustCompiler`.

import Lean
import Lean.Util.CollectAxioms
import A2aTrustKernel
import EcosystemTrustKernel

open Lean

private def allowedAxioms : List Name :=
  [`propext, `Classical.choice, `Quot.sound]

private def auditedTheorems : List Name := [
  -- Pillar 1: A2aTrustKernel (20 public theorems)
  `A2aTrustKernel.resolveRequiredSuite_anti_downgrade,
  `A2aTrustKernel.resolveRequiredSuite_no_empty_key,
  `A2aTrustKernel.resolveRequiredSuite_pqc_min_refuses_ed_only,
  `A2aTrustKernel.policy_resolve_and_startup_fail_closed,
  `A2aTrustKernel.wire_suite_never_weakens_authority,
  `A2aTrustKernel.hybrid_strict_and_admission,
  `A2aTrustKernel.canonical_v1_v2_domain_separation,
  `A2aTrustKernel.canonical_v2_injective,
  `A2aTrustKernel.task_state_terminal_disjoint,
  `A2aTrustKernel.task_state_terminal_absorbing,
  `A2aTrustKernel.jws_alg_pinning_fail_closed,
  `A2aTrustKernel.jws_alg_none_rejected,
  `A2aTrustKernel.jws_selective_pin_soundness,
  `A2aTrustKernel.sse_cursor_strictly_monotonic_no_duplicates,
  `A2aTrustKernel.timestamp_skew_symmetric,
  `A2aTrustKernel.validRegName_rejects_hostile_bytes,
  `A2aTrustKernel.validPort_sound,
  `A2aTrustKernel.historyLength_non_negative_exact,
  `A2aTrustKernel.checkVersion_pinning_exact,
  `A2aTrustKernel.httpStatusFor_closed_range,
  -- Pillars 2–17: EcosystemTrustKernel (45 public theorems)
  `EcosystemTrustKernel.verifierKind_closed_bijection,
  `EcosystemTrustKernel.quorumProfile_hard_enforced_posture,
  `EcosystemTrustKernel.boid_quorum_single_key_sybil_cap,
  `EcosystemTrustKernel.boid_quorum_same_family_collapse,
  `EcosystemTrustKernel.boid_hard_enforced_rejects_unattested_and_blank,
  `EcosystemTrustKernel.synchronousLevel_certified_floor_exact,
  `EcosystemTrustKernel.swarm_tripped_blocks_before_cooldown,
  `EcosystemTrustKernel.swarm_half_open_rejects_bulk_and_concurrent,
  `EcosystemTrustKernel.swarm_threshold_breach_trips,
  `EcosystemTrustKernel.global_suite_binding_exact,
  `EcosystemTrustKernel.global_suite_no_downgrade_monotonic,
  `EcosystemTrustKernel.cnsa2_tls_profile_strict,
  `EcosystemTrustKernel.classification_lattice_laws,
  `EcosystemTrustKernel.sovereign_export_local_only_and_shadow_confined,
  `EcosystemTrustKernel.audit_chain_asi_hard_forces_v2,
  `EcosystemTrustKernel.audit_chain_v2_ratchet_irreversible,
  `EcosystemTrustKernel.m_of_n_quorum_sound,
  `EcosystemTrustKernel.capability_never_overrides_deny,
  `EcosystemTrustKernel.capability_attenuation_strictly_monotone,
  `EcosystemTrustKernel.op_level_ceiling_exact,
  `EcosystemTrustKernel.global_config_local_sqlite_preserves_invariants,
  `EcosystemTrustKernel.global_config_enterprise_pg_age_batman_all_floors_enforced,
  `EcosystemTrustKernel.mcp_profile_core_and_full_algebra,
  `EcosystemTrustKernel.visibility_unknown_scope_fails_closed_to_private,
  `EcosystemTrustKernel.visibility_private_blank_caller_and_as_agent_isolated,
  `EcosystemTrustKernel.visibility_subtree_no_sibling_swallow,
  `EcosystemTrustKernel.visibility_narrowest_scope_meet_monotone,
  `EcosystemTrustKernel.pubkey_bind_admin_fail_closed,
  `EcosystemTrustKernel.mtls_binding_mode_fail_closed,
  `EcosystemTrustKernel.envelope_version_crypto_erase_and_aad_fail_closed,
  `EcosystemTrustKernel.envelope_v3_header_exact,
  `EcosystemTrustKernel.federation_inbound_taint_non_destructive,
  `EcosystemTrustKernel.federation_push_sig_matrix_exact,
  `EcosystemTrustKernel.federation_remote_transition_authz_sound,
  `EcosystemTrustKernel.replay_nonce_leave_and_in_flight,
  `EcosystemTrustKernel.auth_backoff_bounded_unbounded_nat,
  `EcosystemTrustKernel.quota_admission_fail_closed_unbounded_int,
  `EcosystemTrustKernel.governance_deny_first_and_h8_anti_escalation,
  `EcosystemTrustKernel.agent_action_inert_blocking_fails_closed,
  `EcosystemTrustKernel.egress_plaintext_ssrf_and_secret_screen,
  `EcosystemTrustKernel.identity_lineage_and_d11_dual_operator_exact,
  `EcosystemTrustKernel.equivocation_non_false_accusation_safety,
  `EcosystemTrustKernel.subkey_validity_window_sound,
  `EcosystemTrustKernel.re_anchor_suite_first_and_exact,
  `EcosystemTrustKernel.asi_hard_floor_grammar_disjoint_and_exact
]

open Lean Elab Command in
run_cmd do
  let env ← getEnv
  if auditedTheorems.length != 65 then
    throwError "AxiomAudit: expected 65 audited theorems, list has {auditedTheorems.length}"
  if auditedTheorems.eraseDups.length != auditedTheorems.length then
    throwError "AxiomAudit: duplicate theorem name in auditedTheorems"
  -- Module-wide scan: refuse ANY custom axiom or opaque constant inside our
  -- proof modules (`A2aTrustKernel` / `EcosystemTrustKernel`).
  let forbidden := env.constants.fold (init := ([] : List Name)) fun acc name ci =>
    let s := name.toString
    if s.startsWith "A2aTrustKernel." || s.startsWith "EcosystemTrustKernel." then
      match ci with
      | .axiomInfo _ | .opaqueInfo _ => name :: acc
      | _ => acc
    else acc
  if !forbidden.isEmpty then
    throwError "AxiomAudit: forbidden custom axiom/opaque constant(s) in proof modules: {forbidden}"
  for thm in auditedTheorems do
    let some ci := env.find? thm
      | throwError "AxiomAudit: theorem {thm} not found in environment"
    match ci with
    | .thmInfo _ => pure ()
    | _ => throwError "AxiomAudit: {thm} is NOT a theorem (possible axiom/opaque smuggling)"
    let axs ← Lean.collectAxioms thm
    let bad := axs.toList.filter (fun ax => !allowedAxioms.contains ax)
    if !bad.isEmpty then
      throwError "AxiomAudit: theorem {thm} uses disallowed axiom(s): {bad}"

def main : IO Unit := do
  IO.println s!"AxiomAudit: PASS — compile-time Lean.collectAxioms verified all {auditedTheorems.length}/{auditedTheorems.length} theorems (20 A2A + 45 Ecosystem) depend strictly on subsets of {allowedAxioms} (0 sorryAx, 0 custom axioms, 0 native_decide)"
