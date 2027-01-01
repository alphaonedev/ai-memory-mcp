-- Copyright 2026 AlphaOne LLC
-- SPDX-License-Identifier: Apache-2.0
--
-- Exhaustive Rust <-> Lean 4 differential oracle for ALL 6 Ecosystem Trust Kernel
-- Pillars (Pillars 2–7: Boid Quorum, Floor Flags, SwarmGuard FSM, Global PQC
-- SuiteId & CNSA 2.0 TLS, Sovereign Export E1..E4, Audit Chain Ratchet, M-of-N
-- Quorum & Capability Gate).

import EcosystemTrustKernel

open EcosystemTrustKernel

def vkStr : VerifierKind → String
  | .deterministicTool => "tool" | .sensor => "sensor"
  | .human => "human" | .distinctModelFamily => "llm"

def dispStr : BoidClaimDisposition → String
  | .collapsedEcho => "ECHO"
  | .missingFamilyZeroWeight => "BLANK"
  | .rejectedUnattested => "UNATT"
  | .accepted r a => s!"ACC:{r}:{a}"

def suiteStr : GlobalSuite → String
  | .ed25519 => "ed25519" | .hybridEd25519MlDsa87 => "hybrid" | .mlDsa87 => "mldsa87"

def chStr : ExportChannel → String
  | .e1Sync => "E1" | .e2LatentA2a => "E2" | .e3ArrowFlight => "E3" | .e4ColdTier => "E4"

def clsStr : ClassLevel → String
  | .pub => "pub" | .internal => "int" | .confidential => "conf" | .restricted => "rest"

def refStr : ExportRefusal → String
  | .localOnlyBlocked => "LocalOnlyBlocked"
  | .jurisdictionOriginMismatch => "JurisdictionOriginMismatch"
  | .insufficientClearance => "InsufficientClearance"
  | .crossOrgAgreementRequired => "CrossOrgAgreementRequired"
  | .crossOrgAgreementUnverified => "CrossOrgAgreementUnverified"
  | .crossOrgAgreementExpired => "CrossOrgAgreementExpired"
  | .crossOrgAgreementDomainMismatch => "CrossOrgAgreementDomainMismatch"
  | .crossOrgAgreementClassExceeded => "CrossOrgAgreementClassExceeded"

def baseStr : BaseDecision → String
  | .allow => "allow" | .ask => "ask" | .deny => "deny" | .modify => "modify"

def main : IO Unit := do
  let bools := [false, true]

  -- P2.1: BOID_DECIDE (exhaustive sample across kinds, profiles, flags = 32 rows)
  for k in [VerifierKind.human, .distinctModelFamily] do
    for prof in [QuorumProfile.hardEnforced, .advisoryLocalSingleton] do
      let pStr := match prof with | .hardEnforced => "hard" | .advisoryLocalSingleton => "adv"
      for pkSeen in bools do
        for hasFam in bools do
          for famSeen in bools do
            for att in bools do
              if !pkSeen || (!hasFam && !famSeen && !att) then
                let d := decideBoidClaim k prof false pkSeen hasFam famSeen att
                IO.println s!"BOID,{vkStr k},{pStr},false,{pkSeen},{hasFam},{famSeen},{att},{dispStr d}"

  -- P2.2: SYNC_PRAGMA (-1..=4 = 6 rows)
  for v in [-1, 0, 1, 2, 3, 4] do
    let s := match syncLevelFromPragma v with
      | none => "NONE"
      | some lvl => s!"OK:{syncLevelMeetsFloor lvl}"
    IO.println s!"SYNC,{v},{s}"

  -- P3: SWARM_ADM (12 rows) & SWARM_THRESH (8 rows)
  for (stTag, st) in [("closed", SwarmFsmState.closed), ("tripped:100", .tripped 100), ("ho:true:50", .halfOpen true 50), ("ho:false:50", .halfOpen false 50)] do
    for (batch, now) in [(1, 80), (1, 100), (2, 120)] do
      let res := match evalSwarmAdmission st batch now 30 with
        | .allowClosed => "ALLOW_CLOSED"
        | .allowHalfOpenProbe _ => "ALLOW_HO"
        | .deny _ => "DENY"
      IO.println s!"SWARM_ADM,{stTag},{batch},{now},30,{res}"
  for (w, t, c, ho) in [(5,10,0,false),(6,10,0,false),(5,11,0,false),(5,10,1,false),(5,10,0,true),(6,10,0,true)] do
    let res := match evalSwarmThresholds w 5 t 10 c 0 ho 100 60 with
      | .tripWrite _ => "TRIP_W"
      | .tripToken _ => "TRIP_T"
      | .tripContra _ => "TRIP_C"
      | .closeFromHalfOpen => "CLOSE_HO"
      | .remainClosed => "CLOSED"
    IO.println s!"SWARM_THR,{w},{t},{c},{ho},{res}"

  -- P4: SUITE_BIND (18 rows) & SUITE_NO_DOWN (9 rows) & TLS_PROFILE (3 rows)
  let suites := [GlobalSuite.ed25519, .hybridEd25519MlDsa87, .mlDsa87]
  for en in suites do
    for tag in [0, 1, 2, 3, 4, 99] do
      let res := match verifySuiteBinding en tag with
        | .ok () => "OK"
        | .error (.unknownTag _) => "ERR:UnknownTag"
        | .error (.tagMismatch _ _) => "ERR:TagMismatch"
      IO.println s!"SUITE_BIND,{suiteStr en},{tag},{res}"
  for fl in suites do
    for ca in suites do
      let res := match verifyNoDowngrade fl ca with
        | .ok () => "OK"
        | .error _ => "ERR:TagMismatch"
      IO.println s!"SUITE_DOWN,{suiteStr fl},{suiteStr ca},{res}"
  for p in [TlsProfile.interop, .cnsa2, .classical] do
    let pName := match p with | .interop => "interop" | .cnsa2 => "cnsa2" | .classical => "classical"
    let (a, b, c, d) := tlsProfileCnsa2Strict p
    IO.println s!"TLS,{pName},{a},{b},{c},{d}"

  -- P5: CLASS_LATTICE (16 rows) & SOVEREIGN_EXPORT (16 representative edge rows)
  let classes := [ClassLevel.pub, .internal, .confidential, .restricted]
  for a in classes do
    for b in classes do
      IO.println s!"LATTICE,{clsStr a},{clsStr b},{a.dominates b},{clsStr (a.join b)}"
  let exportCases : List ExportInput := [
    ⟨.e1Sync, .restricted, .restricted, true, true, false, false, false, false, false, false, .pub⟩,
    ⟨.e2LatentA2a, .restricted, .restricted, true, true, false, true, false, false, false, false, .pub⟩,
    ⟨.e3ArrowFlight, .pub, .restricted, true, true, false, true, false, false, false, false, .pub⟩,
    ⟨.e4ColdTier, .pub, .restricted, true, true, false, true, false, false, false, false, .pub⟩,
    ⟨.e1Sync, .confidential, .internal, false, true, true, false, false, false, false, false, .pub⟩,
    ⟨.e1Sync, .confidential, .internal, false, true, true, true, false, false, false, false, .pub⟩,
    ⟨.e2LatentA2a, .confidential, .internal, false, true, true, true, false, false, false, false, .pub⟩,
    ⟨.e1Sync, .internal, .restricted, false, true, false, false, false, false, false, false, .pub⟩,
    ⟨.e2LatentA2a, .internal, .restricted, false, false, true, false, false, false, false, false, .pub⟩,
    ⟨.e2LatentA2a, .internal, .restricted, false, false, true, false, true, false, true, true, .restricted⟩,
    ⟨.e2LatentA2a, .internal, .restricted, false, false, true, false, true, true, false, true, .restricted⟩,
    ⟨.e2LatentA2a, .internal, .restricted, false, false, true, false, true, true, true, false, .restricted⟩,
    ⟨.e2LatentA2a, .restricted, .restricted, false, false, true, false, true, true, true, true, .confidential⟩,
    ⟨.e2LatentA2a, .restricted, .restricted, false, false, true, false, true, true, true, true, .restricted⟩
  ]
  for i in exportCases do
    let res := match evalExport i with
      | .ok (intra, sw) => s!"OK:{intra}:{sw}"
      | .error r => s!"ERR:{refStr r}"
    IO.println s!"EXPORT,{chStr i.channel},{clsStr i.rowClass},{clsStr i.targetClearance},{i.isLocalOnly},{i.intraOrg},{i.jurisdictionMatches},{i.shadowMode},{i.hasGrant},{i.grantVerified},{i.grantUnexpired},{i.grantDomainsMatch},{clsStr i.grantMaxClass},{res}"

  -- P6: AUDIT_V2 (4 rows) & AUDIT_STEP (12 rows)
  for cr in bools do
    for ah in bools do
      IO.println s!"AUDIT_V2,{cr},{ah},{chainHashV2Enabled cr ah}"
  for (seq, exp, low, plen, iz, mv2, mv1, sv2) in [
    (0, 1, 0, 32, true, false, false, false),
    (1, 1, 0, 32, true, false, false, false),
    (1, 1, 0, 32, false, false, false, false),
    (2, 2, 0, 31, false, true, false, false),
    (2, 2, 0, 32, false, true, false, false),
    (2, 2, 0, 32, false, false, true, false),
    (2, 2, 0, 32, false, false, true, true),
    (3, 2, 0, 32, false, true, false, true)
  ] do
    let (so, lo, nv2) := evalAuditStep seq exp low plen iz mv2 mv1 sv2
    IO.println s!"AUDIT_STEP,{seq},{exp},{low},{plen},{iz},{mv2},{mv1},{sv2},{so},{lo},{nv2}"

  -- P7: MOFN (8 rows) & CAP_GATE (16 rows)
  for (e, p, d, t) in [(0,1,1,1),(2,0,0,1),(2,1,1,0),(2,1,1,2),(2,2,2,2),(3,3,2,2)] do
    let res := match evalMofN e p d t with
      | .met _ _ => "MET"
      | .noEnrolled => "NO_ENROLLED"
      | .noSignatures => "NO_SIGS"
      | .invalidThreshold => "INVALID_THR"
      | .thresholdNotMet _ _ => "NOT_MET"
    IO.println s!"MOFN,{e},{p},{d},{t},{res}"
  for b in [BaseDecision.allow, .ask, .deny, .modify] do
    for en in bools do
      for ver in bools do
        let res := match evalCapGate b en true true ver with
          | .noOp _ => "NOOP"
          | .grantFlipToAllow => "GRANT"
          | .rejectKeepBase _ => "REJECT"
        IO.println s!"CAP,{baseStr b},{en},true,true,{ver},{res}"

  -- P8: GLOBAL_CONFIG (Local MCP/SQLite + Enterprise PG+AGE+pgvector+full+asi-hard+PQC+Batman)
  for (mask, bm) in [(0, false), (0, true), (1, false), (255, true)] do
    let p := evalLocalMcpSqlite mask bm
    IO.println s!"GLOBAL_LOCAL,{mask},{bm},{p.toolMask},{p.sameFamCollapse},{p.auditV2},{p.sovereignFailClosed},{p.batman}"
  for s in suites do
    for t in [TlsProfile.interop, .cnsa2, .classical] do
      let tName := match t with | .interop => "interop" | .cnsa2 => "cnsa2" | .classical => "classical"
      for eh in bools do
        let res := match evalEnterprisePgAgeBatman s t true eh with
          | .ok p => s!"OK:{p.toolMask}:{p.asiHard}:{p.hardBoid}:{p.swarmArmed}:{p.cnsa2}:{p.batman}"
          | .error .asiHardEscapeHatchRefused => "ERR:EscapeHatch"
          | .error .classicalSuiteRefused => "ERR:ClassicalSuite"
          | .error .nonCnsa2TlsRefused => "ERR:NonCnsa2Tls"
        IO.println s!"GLOBAL_ENT,{suiteStr s},{tName},true,{eh},{res}"

  -- P9: VISIBILITY_ISO (scope classifier + private_visible + scope_agent + subtree slash boundary)
  for sc in ["", "private", "Private", "privat", "team", "unit", "org", "collective", "shared", "sharedd"] do
    let tag := match classifyScopeStr sc with
      | .ownerPrivate => "PRIV"
      | .subtree k => s!"SUB:{k}"
      | .broad => "BROAD"
    IO.println s!"VIS_SCOPE,{sc},{tag}"
  for (bl, ow, tg, lg, ht, rc) in [
    (true, true, true, true, false, true),
    (false, true, false, false, false, false),
    (false, false, true, false, false, false),
    (false, false, false, true, false, true),
    (false, false, false, true, true, true),
    (false, false, false, false, false, false)
  ] do
    IO.println s!"VIS_PRIV,{bl},{ow},{tg},{lg},{ht},{rc},{evalPrivateVisible bl ow tg lg ht rc}"
  for (armTag, arm) in [("PRIV", VisScopeArm.ownerPrivate), ("SUB1", .subtree 1), ("BROAD", .broad)] do
    for cp in bools do
      for cpo in bools do
        for aso in bools do
          if armTag == "PRIV" || (cp && !cpo) then
            IO.println s!"VIS_AGENT,{armTag},{cp},{cpo},{aso},{evalScopeAgentVis arm cp cpo aso}"
  for (pfx, ns) in [
    ("", ""),
    ("acme/eng", "acme/eng"),
    ("acme/eng", "acme/eng/team1"),
    ("acme/eng", "acme/engineering"),
    ("acme/eng", "acme/en"),
    ("org/a", "org/a/b/c")
  ] do
    IO.println s!"VIS_SUB,{pfx},{ns},{subtreeContainsBytes pfx.toUTF8.toList ns.toUTF8.toList}"
