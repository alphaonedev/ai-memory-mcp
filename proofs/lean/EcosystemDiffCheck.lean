-- Copyright 2026 AlphaOne LLC
-- SPDX-License-Identifier: Apache-2.0
--
-- Exhaustive Rust <-> Lean 4 differential oracle for ALL 16 Ecosystem Trust Kernel
-- Pillars (Pillars 2–17, paired with Pillar 1 in `DiffCheck.lean`).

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

def hexNib (n : Nat) : Char :=
  if n < 10 then Char.ofNat (48 + n) else Char.ofNat (87 + n)

def toHexStr (s : String) : String :=
  String.ofList <| s.toUTF8.toList.flatMap fun b =>
    [hexNib (b.toNat / 16), hexNib (b.toNat % 16)]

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
  -- P2.1b: explicit pkEmpty = true boundary witnesses
  for k in [VerifierKind.human, .distinctModelFamily] do
    let d := decideBoidClaim k .hardEnforced true false true false true
    IO.println s!"BOID,{vkStr k},hard,true,false,true,false,true,{dispStr d}"

  -- P2.2: SYNC_PRAGMA (-1..=4 = 6 rows)
  for v in [-1, 0, 1, 2, 3, 4] do
    let s := match syncLevelFromPragma v with
      | none => "NONE"
      | some lvl => s!"OK:{syncLevelMeetsFloor lvl}"
    IO.println s!"SYNC,{v},{s}"

  -- P3: SWARM_ADM (16 rows — includes now=60 < 50+30 unexpired-lease HalfOpen denial!) & SWARM_THRESH (6 rows)
  for (stTag, st) in [("closed", SwarmFsmState.closed), ("tripped:100", .tripped 100), ("ho:true:50", .halfOpen true 50), ("ho:false:50", .halfOpen false 50)] do
    for (batch, now) in [(1, 60), (1, 80), (1, 100), (2, 120)] do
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
    let (a, b, c, d, e) := tlsProfileCnsa2Strict p
    IO.println s!"TLS,{pName},{a},{b},{c},{d},{e}"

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

  -- P8: GLOBAL_CONFIG (Composed Local MCP/SQLite + Enterprise PG+AGE+pgvector+full+asi-hard+PQC+Batman)
  for (mask, bm) in [(0, false), (0, true), (1, false), (255, true)] do
    let p := evalLocalMcpSqlite mask bm
    IO.println s!"GLOBAL_LOCAL,{mask},{bm},{p.toolMask},{p.sameFamCollapse},{p.cryptoEgressClosed},{p.auditV2},{p.sovereignFailClosed},{p.batman}"
  for s in suites do
    for t in [TlsProfile.interop, .cnsa2, .classical] do
      let tName := match t with | .interop => "interop" | .cnsa2 => "cnsa2" | .classical => "classical"
      for eh in bools do
        let res := match evalEnterprisePgAgeBatman s t true eh with
          | .ok p => s!"OK:{p.toolMask}:{p.asiHard}:{p.hardBoid}:{p.cryptoEgressClosed}:{p.cnsa2}:{p.batman}"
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

  -- P9b: VIS_MEET (canonical lattice meet incl. out-of-range Subtree(0/4))
  let visArms := [("PRIV", VisScopeArm.ownerPrivate), ("SUB0", .subtree 0), ("SUB1", .subtree 1), ("SUB2", .subtree 2), ("SUB3", .subtree 3), ("BROAD", .broad)]
  let armStr : VisScopeArm → String
    | .ownerPrivate => "PRIV" | .subtree k => s!"SUB{k}" | .broad => "BROAD"
  for (atag, a) in visArms do
    for (btag, b) in [("PRIV", VisScopeArm.ownerPrivate), ("SUB1", .subtree 1), ("BROAD", .broad)] do
      IO.println s!"VIS_MEET,{atag},{btag},{armStr (a.meet b)}"

  -- P10: PUBKEY_BIND (16 exhaustive rows) & MTLS_MODE (10 rows)
  for kb in bools do
    for ht in bools do
      for rr in bools do
        for rh in bools do
          let res := match evalPubkeyBindAdmission kb ht rr rh with
            | .admit => "ADMIT"
            | .refuseClaimedAdmin => "CLAIMED"
            | .refuseRegistryEnrolled => "ENROLLED"
            | .refuseRegistryUnreadable => "UNREADABLE"
          IO.println s!"PUBKEY_BIND,{kb},{ht},{rr},{rh},{res}"
  for (hasRaw, tok, mapCfg) in [
    (false, "", false), (false, "", true), (true, "off", true), (true, "WARN", false),
    (true, " enforce ", false), (true, "", true), (true, "strict", true), (true, "none", false)
  ] do
    let opt := if hasRaw then some tok else none
    let res := match resolveMtlsMode opt mapCfg with
      | some .off => "OFF" | some .warn => "WARN" | some .enforce => "ENFORCE" | none => "ERR"
    IO.println s!"MTLS_MODE,{hasRaw},{tok},{mapCfg},{res}"
  -- Hex-encoded whitespace/0x0C/NBSP parity witnesses for Pillar 10 mTLS mode
  for (tok, mapCfg) in [("\x0cenforce", false), ("\tenforce\r\n", false), ("\u00a0enforce", false), ("\x0coff", true)] do
    let res := match resolveMtlsMode (some tok) mapCfg with
      | some .off => "OFF" | some .warn => "WARN" | some .enforce => "ENFORCE" | none => "ERR"
    IO.println s!"MTLS_HEX,{toHexStr tok},{mapCfg},{res}"

  -- P11: ENV_VER (8 rows) & ENV_V3_HDR (7 rows)
  for (tag, ob) in [("NONE", none), ("02", some 0x02), ("03", some 0x03), ("04", some 0x04), ("05", some 0x05), ("06", some 0x06), ("07", some 0x07), ("FF", some 0xFF)] do
    let d := classifyEnvelopeVer ob
    let dStr := match d with
      | .legacyAgent => "LEG" | .perRecord => "REC" | .erased => "ERASED"
      | .scopeBound => "SCOPE" | .pqcV3 => "V3" | .reservedPqc => "RES" | .unknown => "UNK"
    IO.println s!"ENV_VER,{tag},{dStr},{unboundOpenAdmitted d},{boundOpenAdmitted d}"
  for (tl, v, sid, kl) in [(3,6,1,1568),(1660,5,1,1568),(1660,6,2,1568),(1660,6,1,100),(1659,6,1,1568),(1660,6,1,1568),(2048,6,1,1568)] do
    let res := match validateEnvV3Header tl v sid kl with
      | .valid => "VALID" | .tooShortPrefix => "SHORT" | .wrongVersion => "VER"
      | .unsupportedSuite => "SUITE" | .invalidKemLen => "KEM" | .truncatedBody => "TRUNC"
    IO.println s!"ENV_V3_HDR,{tl},{v},{sid},{kl},{res}"

  -- P12: INBOUND_TAINT (8 rows), PUSH_SIG (16 rows), REMOTE_TRANS (12 rows)
  for (tag, lc) in [("NORM", TaintLifecycle.normal), ("CONT", .contaminated), ("QUAR", .quarantined), ("TOMB", .tombstoned)] do
    for hm in bools do
      let res := match evalInboundTaint lc hm with
        | .noOp => "NOOP" | .keepQuarantinedStampMarker => "KEEP_QUAR" | .transitionToContaminated => "TO_CONT"
      IO.println s!"INBOUND_TAINT,{tag},{hm},{res}"
  for sp in bools do
    for ke in bools do
      for sv in bools do
        for nf in bools do
          let res := match evalPushSigMatrix sp ke sv nf with
            | .verified => "VERIFIED" | .refuseInvalidSig => "BAD_SIG" | .refuseReplay => "REPLAY"
            | .refuseNoEnrolledKey => "NO_KEY" | .refuseMissingSig => "NO_SIG" | .degradedAllowUnenrolled => "DEGRADED"
          IO.println s!"PUSH_SIG,{sp},{ke},{sv},{nf},{res}"
  for (lc, sp, ke, sv, rs) in [
    (true,true,true,true,false), (false,false,true,true,true), (false,false,true,true,false),
    (false,true,false,true,true), (false,true,false,true,false), (false,true,true,false,false),
    (false,true,true,false,true), (false,true,true,true,true), (false,true,true,true,false)
  ] do
    let res := match evalRemoteTransitionAuthz lc sp ke sv rs with
      | .accept => "ACC" | .acceptUnverified => "ACC_UNV" | .rejectLeaseConflict => "LEASE"
      | .rejectUnsigned => "UNSIG" | .rejectNotEnrolled => "NOT_ENR" | .rejectForged => "FORGED"
    IO.println s!"REMOTE_TRANS,{lc},{sp},{ke},{sv},{rs},{res}"

  -- P13: NONCE_LEAVE (6 rows), AUTH_BACKOFF (6 rows), QUOTA_ADM (7 rows)
  for cur in [0, 1, 2, 5] do
    let (rem, pr) := evalNonceLeave cur
    IO.println s!"NONCE_LEAVE,{cur},{rem},{pr},{evalHasOtherInFlight cur true},{evalHasOtherInFlight cur false}"
  for (f, b, md, ms) in [(0,1,10,300),(1,2,10,300),(10,2,8,300),(100,2,63,300),(0,0,5,0),(5,1,2,10)] do
    IO.println s!"AUTH_BACKOFF,{f},{b},{md},{ms},{computeAuthBackoffSecs f b md ms}"
  for (u, d, l) in [
    (-1,1,10),(0,-1,10),(0,1,-1),(5,5,10),(5,6,10),(0,0,0),(100,0,100),
    (-9223372036854775808,1,10),(9223372036854775807,0,9223372036854775807),
    (9223372036854775807,1,9223372036854775807)
  ] do
    IO.println s!"QUOTA_ADM,{u},{d},{l},{evalQuotaAdmission u d l}"

  -- P14: GOV_COMBINE (10 rows) & ACTION_STEP (12 rows)
  for (mo, rd, hd, hm, nc, dd) in [
    (true,true,true,true,true,true), (false,true,false,true,false,false), (false,false,true,true,false,false),
    (false,false,false,true,true,true), (false,false,false,true,true,false), (false,false,false,true,false,true),
    (false,false,false,false,false,false)
  ] do
    let res := match combineGovDecisions mo rd hd hm nc dd with
      | .allow => "ALLOW" | .modify => "MODIFY" | .deny => "DENY"
    IO.println s!"GOV_COMBINE,{mo},{rd},{hd},{hm},{nc},{dd},{res}"
  for (stTag, st) in [("APP", RuleMatcherStatus.applies), ("NO", .doesNotApply), ("INERT", .inert)] do
    for (svTag, sv) in [("REF", RuleSeverity.refuse), ("ESC", .escalate), ("WARN", .warn), ("LOG", .log)] do
      let res := match evalAgentActionStep st sv with
        | .refuse => "REF" | .escalate => "ESC" | .warn => "WARN" | .cont => "CONT"
      IO.println s!"ACTION_STEP,{stTag},{svTag},{res}"

  -- P15: EGRESS_POL (12 rows) & SCREEN_SIG (2 rows)
  for (mTag, m) in [("ALLOW", EgressPolicyMode.allow), ("DENY", .deny), ("LOOP", .loopbackOnly)] do
    for hp in bools do
      for lb in bools do
        IO.println s!"EGRESS_POL,{mTag},{hp},{lb},{evalEgressPolicy m hp lb}"
  for red in bools do
    IO.println s!"SCREEN_SIG,{red},{shouldDropWriteSigAfterScreen red}"

  -- P16: LINEAGE (10 rows) & D11_GATE (10 rows)
  for (em, req, fg, rv) in [
    (true,false,false,false), (true,true,false,false), (false,true,true,true),
    (false,false,true,false), (false,true,false,true), (false,false,false,false)
  ] do
    let res := match evalLineagePrecedence em req fg rv with
      | .unknown => "UNK" | .missing => "MISS" | .forged => "FORGED" | .revoked => "REV" | .notDetected => "OK"
    IO.println s!"LINEAGE,{em},{req},{fg},{rv},{res}"
  for (ex, bl, so, dk, o1, o2, su, s1, s2) in [
    (true,false,false,false,true,true,true,true,true),
    (false,true,false,false,true,true,true,true,true),
    (false,false,true,false,true,true,true,true,true),
    (false,false,false,true,true,true,true,true,true),
    (false,false,false,false,false,true,true,true,true),
    (false,false,false,false,true,true,false,true,true),
    (false,false,false,false,true,true,true,false,true),
    (false,false,false,false,true,true,true,true,true)
  ] do
    let res := match evalD11Gate ex bl so dk o1 o2 su s1 s2 with
      | .valid => "VALID" | .expired => "EXP" | .invalidField => "BLANK" | .selfOrg => "SELF"
      | .duplicateOperatorKey => "DUP" | .operatorNotEnrolled => "UNENR"
      | .suiteMismatch => "SUITE" | .signatureInvalid => "SIG"
    IO.println s!"D11_GATE,{ex},{bl},{so},{dk},{o1},{o2},{su},{s1},{s2},{res}"

  -- P17: EQUIV (7 rows), SUBKEY_WIN (6 rows), REANCHOR (8 rows), FLOOR_GRAMMAR (10 rows)
  for (s, su, ep, sq, hd, ec) in [
    (false,true,true,true,true,true), (true,false,true,true,true,true),
    (true,true,false,true,true,true), (true,true,true,false,true,true),
    (true,true,true,true,false,true), (true,true,true,true,true,false),
    (true,true,true,true,true,true)
  ] do
    let res := match evalEquivocation s su ep sq hd ec with
      | .equivocation => "EQUIV" | .indeterminate => "INDET" | .sigInvalid => "SIG"
      | .subjMismatch => "SUBJ" | .epochMismatch => "EPOCH" | .seqMismatch => "SEQ" | .sameHash => "SAME"
    IO.println s!"EQUIV,{s},{su},{ep},{sq},{hd},{ec},{res}"
  for (ap, nw, nb, na) in [
    (false, 100, 0, 200), (true, 100, 100, 200), (true, 200, 100, 200),
    (true, 99, 100, 200), (true, 201, 100, 200), (true, 150, 200, 100),
    (true, -9223372036854775808, -9223372036854775808, 9223372036854775807),
    (true, 9223372036854775807, -9223372036854775808, 9223372036854775807)
  ] do
    IO.println s!"SUBKEY_WIN,{ap},{nw},{nb},{na},{evalSubkeyValidity ap nw nb na}"
  for su in bools do
    for sl in bools do
      for sv in bools do
        let res := match evalReAnchorStep su sl sv with
          | .valid => "VALID" | .suiteError => "SUITE" | .malformedSig => "MALF" | .sigInvalid => "SIG"
        IO.println s!"REANCHOR,{su},{sl},{sv},{res}"
  for tok in ["", "1", "true", "YES", " on ", "0", "false", "NO", " off ", "refuse", "REFUSE", "warn"] do
    IO.println s!"FLOOR_GRAM,{tok},{isTruthyEnvStr tok},{isFalsyEnvStr tok},{secretScreenRefuseStr tok},{plaintextPeersSafeStr tok}"
  -- Hex-encoded whitespace/0x0C/NBSP parity witnesses for Pillar 17 floor grammar
  for tok in ["\x0ctrue", "\x0cfalse", "\x0crefuse", "\ttrue\r\n", "\tfalse\r\n", "\u00a0true"] do
    IO.println s!"FLOOR_HEX,{toHexStr tok},{isTruthyEnvStr tok},{isFalsyEnvStr tok},{secretScreenRefuseStr tok},{plaintextPeersSafeStr tok}"
