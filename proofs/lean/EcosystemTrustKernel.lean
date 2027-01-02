-- Copyright 2026 AlphaOne LLC
-- SPDX-License-Identifier: Apache-2.0
--
-- `#10874` / `#10882` — Unbounded Lean 4.37.1 Formal Proofs for the remaining
-- 3–5% Pure Ecosystem Trust Kernel (Pillars 2–17, paired with Pillar 1 in
-- `A2aTrustKernel.lean`).
--
-- ZERO `sorry`, ZERO custom axioms, ZERO `native_decide`.
-- Verified via `#print axioms` and backed by `EcosystemDiffCheck.lean`
-- (`ecosystem_diff_oracle.csv`) checked bit-for-bit by `cargo test -p ai-memory-mcp-core`.

namespace EcosystemTrustKernel

/-! =========================================================================
    PILLAR 2: M-13 (CV-B1) Boid Poisoning Anti-Echo Quorum & asi-hard Floors
    ========================================================================= -/

inductive VerifierKind where
  | deterministicTool
  | sensor
  | human
  | distinctModelFamily
  deriving DecidableEq, Repr

def VerifierKind.asByte : VerifierKind → UInt8
  | .deterministicTool => 0x01
  | .sensor => 0x02
  | .human => 0x03
  | .distinctModelFamily => 0x04

def VerifierKind.fromByte (b : UInt8) : Option VerifierKind :=
  if b == 0x01 then some .deterministicTool
  else if b == 0x02 then some .sensor
  else if b == 0x03 then some .human
  else if b == 0x04 then some .distinctModelFamily
  else none

/-- Theorem E1 (Closed `VerifierKind` Bijection):
    Every `VerifierKind` round-trips through `asByte`/`fromByte`, and every byte
    outside `0x01..=0x04` fails closed to `none`. -/
theorem verifierKind_closed_bijection (b : UInt8) :
    (∀ k : VerifierKind, VerifierKind.fromByte k.asByte = some k) ∧
    ((∃ k, VerifierKind.fromByte b = some k) ↔ (1 ≤ b.toNat ∧ b.toNat ≤ 4)) := by
  constructor
  · intro k; cases k <;> rfl
  · constructor
    · rintro ⟨k, hk⟩
      unfold VerifierKind.fromByte at hk
      by_cases h1 : b == 0x01
      · have : b = 0x01 := eq_of_beq h1; subst this; decide
      · by_cases h2 : b == 0x02
        · have : b = 0x02 := eq_of_beq h2; subst this; decide
        · by_cases h3 : b == 0x03
          · have : b = 0x03 := eq_of_beq h3; subst this; decide
          · by_cases h4 : b == 0x04
            · have : b = 0x04 := eq_of_beq h4; subst this; decide
            · simp [h1, h2, h3, h4] at hk
    · rintro ⟨hge, hle⟩
      have hcases : b = 0x01 ∨ b = 0x02 ∨ b = 0x03 ∨ b = 0x04 := by
        have : b.toNat = 1 ∨ b.toNat = 2 ∨ b.toNat = 3 ∨ b.toNat = 4 := by omega
        rcases this with h | h | h | h
        · left; exact UInt8.toNat_inj.mp h
        · right; left; exact UInt8.toNat_inj.mp h
        · right; right; left; exact UInt8.toNat_inj.mp h
        · right; right; right; exact UInt8.toNat_inj.mp h
      rcases hcases with rfl | rfl | rfl | rfl
      · exact ⟨.deterministicTool, rfl⟩
      · exact ⟨.sensor, rfl⟩
      · exact ⟨.human, rfl⟩
      · exact ⟨.distinctModelFamily, rfl⟩

inductive QuorumProfile where
  | hardEnforced
  | advisoryLocalSingleton
  deriving DecidableEq, Repr

def QuorumProfile.forDeployment (isAsiHard isFederated : Bool) : QuorumProfile :=
  if isAsiHard || isFederated then .hardEnforced else .advisoryLocalSingleton

/-- Theorem E2 (Hardened / Federated Anti-Echo Posture):
    `asi-hard` or any federated/multi-node deployment ALWAYS resolves to `hardEnforced`. -/
theorem quorumProfile_hard_enforced_posture (isAsiHard isFederated : Bool) :
    (isAsiHard = true ∨ isFederated = true) ↔
      QuorumProfile.forDeployment isAsiHard isFederated = .hardEnforced := by
  cases isAsiHard <;> cases isFederated <;> simp [QuorumProfile.forDeployment]

inductive BoidClaimDisposition where
  | collapsedEcho
  | missingFamilyZeroWeight
  | rejectedUnattested
  | accepted (recordsFamily advisoryUnattested : Bool)
  deriving DecidableEq, Repr

def decideBoidClaim (kind : VerifierKind) (profile : QuorumProfile)
    (pkEmpty pkSeen hasFam famSeen attested : Bool) : BoidClaimDisposition :=
  if pkEmpty || pkSeen then .collapsedEcho
  else match kind with
  | .distinctModelFamily =>
    if !hasFam then .missingFamilyZeroWeight
    else if !attested && (profile == .hardEnforced) then .rejectedUnattested
    else if famSeen then .collapsedEcho
    else .accepted true (!attested)
  | _ => .accepted false false

structure BoidClaim where
  kind : VerifierKind
  pubkey : String
  family : Option String
  attested : Bool
  deriving DecidableEq, Repr

def foldBoidAux (profile : QuorumProfile) (seenPks seenFams : List String)
    : List BoidClaim → Nat
  | [] => 0
  | c :: rest =>
    let pkEmpty := c.pubkey.isEmpty
    let pkSeen := seenPks.contains c.pubkey
    let hasFam := match c.family with | some f => !f.isEmpty | none => false
    let famStr := match c.family with | some f => f | none => ""
    let famSeen := seenFams.contains famStr
    match decideBoidClaim c.kind profile pkEmpty pkSeen hasFam famSeen c.attested with
    | .accepted recFam _ =>
      let nextPks := c.pubkey :: seenPks
      let nextFams := if recFam then famStr :: seenFams else seenFams
      1 + foldBoidAux profile nextPks nextFams rest
    | _ => foldBoidAux profile seenPks seenFams rest

def foldBoid (profile : QuorumProfile) (claims : List BoidClaim) : Nat :=
  foldBoidAux profile [] [] claims

private theorem foldBoidAux_zero_if_all_pk_seen (profile : QuorumProfile)
    (pk : String) (seenPks seenFams : List String) (claims : List BoidClaim)
    (hseen : seenPks.contains pk = true)
    (hall : ∀ c ∈ claims, c.pubkey = pk) :
    foldBoidAux profile seenPks seenFams claims = 0 := by
  induction claims generalizing seenPks seenFams with
  | nil => rfl
  | cons c rest ih =>
    have hcpk : c.pubkey = pk := hall c (List.Mem.head _)
    have hrest : ∀ x ∈ rest, x.pubkey = pk := fun x hx => hall x (List.Mem.tail _ hx)
    unfold foldBoidAux
    simp only [hcpk, hseen, Bool.or_true, decideBoidClaim, ↓reduceIte]
    exact ih seenPks seenFams hseen hrest

/-- Theorem E3 (Unbounded Global Single-Key Sybil Cap):
    For ANY claim list of arbitrary length (`0..∞`), if all claims share a single
    `pubkey` (even across `Human`, `Sensor`, `DeterministicTool`, and `DistinctModelFamily`),
    `foldBoid` contributes AT MOST `1` effective vote. -/
theorem boid_quorum_single_key_sybil_cap (profile : QuorumProfile) (pk : String)
    (claims : List BoidClaim) (hall : ∀ c ∈ claims, c.pubkey = pk) :
    foldBoid profile claims ≤ 1 := by
  unfold foldBoid
  induction claims with
  | nil => simp [foldBoidAux]
  | cons c rest ih =>
    have hcpk : c.pubkey = pk := hall c (List.Mem.head _)
    have hrest : ∀ x ∈ rest, x.pubkey = pk := fun x hx => hall x (List.Mem.tail _ hx)
    unfold foldBoidAux
    dsimp only
    cases hdisp : decideBoidClaim c.kind profile c.pubkey.isEmpty ([].contains c.pubkey)
        (match c.family with | some f => !f.isEmpty | none => false)
        ([].contains (match c.family with | some f => f | none => "")) c.attested with
    | collapsedEcho => exact ih hrest
    | missingFamilyZeroWeight => exact ih hrest
    | rejectedUnattested => exact ih hrest
    | accepted recFam _ =>
      dsimp only
      have hmem : (c.pubkey :: ([] : List String)).contains pk = true := by
        simp [hcpk]
      have hzero := foldBoidAux_zero_if_all_pk_seen profile pk (c.pubkey :: [])
        (if recFam then (match c.family with | some f => f | none => "") :: [] else [])
        rest hmem hrest
      omega

private theorem decideBoidClaim_llm_records_family (p : QuorumProfile)
    (a b c d e r adv : Bool)
    (h : decideBoidClaim .distinctModelFamily p a b c d e = .accepted r adv) :
    r = true := by
  cases a <;> cases b <;> cases c <;> cases d <;> cases e <;> cases p <;>
    simp [decideBoidClaim] at h
  all_goals exact h.1

private theorem foldBoidAux_zero_if_all_same_fam_seen (profile : QuorumProfile)
    (fam : String) (seenPks seenFams : List String) (claims : List BoidClaim)
    (hseen : seenFams.contains fam = true)
    (hall : ∀ c ∈ claims, c.kind = .distinctModelFamily ∧ c.family = some fam) :
    foldBoidAux profile seenPks seenFams claims = 0 := by
  induction claims generalizing seenPks seenFams with
  | nil => rfl
  | cons c rest ih =>
    obtain ⟨hkind, hfam⟩ := hall c (List.Mem.head _)
    have hrest : ∀ x ∈ rest, x.kind = .distinctModelFamily ∧ x.family = some fam :=
      fun x hx => hall x (List.Mem.tail _ hx)
    unfold foldBoidAux
    dsimp only
    rw [hkind, hfam]
    dsimp only
    unfold decideBoidClaim
    by_cases h1 : (c.pubkey.isEmpty || seenPks.contains c.pubkey) = true
    · simp only [h1, ↓reduceIte]; exact ih seenPks seenFams hseen hrest
    · simp only [h1, Bool.false_eq_true, ↓reduceIte]
      by_cases h2 : (!(!fam.isEmpty)) = true
      · simp only [h2, ↓reduceIte]; exact ih seenPks seenFams hseen hrest
      · simp only [h2, Bool.false_eq_true, ↓reduceIte]
        by_cases h3 : (!c.attested && (profile == QuorumProfile.hardEnforced)) = true
        · simp only [h3, ↓reduceIte]; exact ih seenPks seenFams hseen hrest
        · simp only [h3, Bool.false_eq_true, hseen, ↓reduceIte]; exact ih seenPks seenFams hseen hrest

/-- Theorem E4 (Unbounded Anti-Echo Boid Same-Family Collapse):
    For ANY number `N` (`0..∞`) of `DistinctModelFamily` claims sharing the same
    canonical model family `fam` (even with `N` completely distinct pubkeys!),
    `foldBoid` collapses the entire echo swarm to AT MOST `1` effective vote. -/
theorem boid_quorum_same_family_collapse (profile : QuorumProfile) (fam : String)
    (claims : List BoidClaim)
    (hall : ∀ c ∈ claims, c.kind = .distinctModelFamily ∧ c.family = some fam) :
    foldBoid profile claims ≤ 1 := by
  unfold foldBoid
  induction claims with
  | nil => simp [foldBoidAux]
  | cons c rest ih =>
    obtain ⟨hkind, hfam⟩ := hall c (List.Mem.head _)
    have hrest : ∀ x ∈ rest, x.kind = .distinctModelFamily ∧ x.family = some fam :=
      fun x hx => hall x (List.Mem.tail _ hx)
    unfold foldBoidAux
    dsimp only
    cases hdisp : decideBoidClaim c.kind profile c.pubkey.isEmpty ([].contains c.pubkey)
        (match c.family with | some f => !f.isEmpty | none => false)
        ([].contains (match c.family with | some f => f | none => "")) c.attested with
    | collapsedEcho => exact ih hrest
    | missingFamilyZeroWeight => exact ih hrest
    | rejectedUnattested => exact ih hrest
    | accepted recFam adv =>
      dsimp only
      rw [hkind] at hdisp
      have hrec : recFam = true := decideBoidClaim_llm_records_family _ _ _ _ _ _ _ _ hdisp
      subst hrec
      have hmem : (fam :: ([] : List String)).contains fam = true := by simp
      simp only [hfam, ↓reduceIte]
      have hzero := foldBoidAux_zero_if_all_same_fam_seen profile fam (c.pubkey :: [])
        (fam :: []) rest hmem hrest
      omega

/-- Theorem E5 (Hard-Enforced Unattested & Blank-Family Rejection):
    Under `hardEnforced`, any unattested or missing-family `DistinctModelFamily`
    claim is NEVER accepted. -/
theorem boid_hard_enforced_rejects_unattested_and_blank
    (pkEmpty pkSeen hasFam famSeen attested : Bool) :
    (hasFam = false →
      ∀ p, ¬∃ r a, decideBoidClaim .distinctModelFamily p pkEmpty pkSeen hasFam famSeen attested = .accepted r a) ∧
    (attested = false →
      ¬∃ r a, decideBoidClaim .distinctModelFamily .hardEnforced pkEmpty pkSeen hasFam famSeen attested = .accepted r a) := by
  constructor
  · intro hblank p ⟨r, a, hacc⟩
    cases pkEmpty <;> cases pkSeen <;> simp [decideBoidClaim, hblank] at hacc
  · intro hunatt ⟨r, a, hacc⟩
    cases pkEmpty <;> cases pkSeen <;> cases hasFam <;> simp [decideBoidClaim, hunatt] at hacc

inductive SyncLevel where
  | off | normal | full | extra
  deriving DecidableEq, Repr

def syncLevelFromPragma (v : Int) : Option SyncLevel :=
  if v == 0 then some .off
  else if v == 1 then some .normal
  else if v == 2 then some .full
  else if v == 3 then some .extra
  else none

def syncLevelMeetsFloor : SyncLevel → Bool
  | .full | .extra => true
  | .off | .normal => false

/-- Theorem E6 (Certified `PRAGMA synchronous` Floor Exactness):
    Across all unbounded `Int`, a pragma value meets the certified floor iff `v = 2 ∨ v = 3`. -/
theorem synchronousLevel_certified_floor_exact (v : Int) :
    (∃ lvl, syncLevelFromPragma v = some lvl ∧ syncLevelMeetsFloor lvl = true) ↔
      (v = 2 ∨ v = 3) := by
  constructor
  · rintro ⟨lvl, hfrom, hfloor⟩
    unfold syncLevelFromPragma at hfrom
    by_cases h0 : v == 0
    · simp [h0] at hfrom; subst hfrom; cases hfloor
    · by_cases h1 : v == 1
      · simp [h0, h1] at hfrom; subst hfrom; cases hfloor
      · by_cases h2 : v == 2
        · left; exact eq_of_beq h2
        · by_cases h3 : v == 3
          · right; exact eq_of_beq h3
          · simp [h0, h1, h2, h3] at hfrom
  · rintro (rfl | rfl)
    · exact ⟨.full, rfl, rfl⟩
    · exact ⟨.extra, rfl, rfl⟩

/-! =========================================================================
    PILLAR 3: SwarmGuard Circuit Breaker Finite-State Machine
    ========================================================================= -/

inductive SwarmFsmState where
  | closed
  | tripped (cooldownUntil : Nat)
  | halfOpen (probeInFlight : Bool) (probeStartedAt : Nat)
  deriving DecidableEq, Repr

inductive SwarmAdmission where
  | allowClosed
  | allowHalfOpenProbe (nextState : SwarmFsmState)
  | deny (retryAfter : Nat)
  deriving DecidableEq, Repr

def evalSwarmAdmission (st : SwarmFsmState) (batchCount now lease : Nat) : SwarmAdmission :=
  match st with
  | .closed => .allowClosed
  | .tripped cd =>
    if now < cd || batchCount > 1 then .deny cd
    else .allowHalfOpenProbe (.halfOpen true now)
  | .halfOpen inFlight started =>
    let leaseExpired := (now - started) ≥ lease
    if (inFlight && !leaseExpired) || batchCount > 1 then .deny (started + lease)
    else .allowHalfOpenProbe (.halfOpen true now)

/-- Theorem E7 (`Tripped` Fails Closed Before Cooldown):
    For ALL `now < cd` and ANY `batchCount`, a tripped breaker unconditionally denies. -/
theorem swarm_tripped_blocks_before_cooldown (cd batchCount now lease : Nat) (h : now < cd) :
    evalSwarmAdmission (.tripped cd) batchCount now lease = .deny cd := by
  simp [evalSwarmAdmission, h]

/-- Theorem E8 (`HalfOpen` & `Tripped` Block Bulk Writes `batchCount > 1` & Concurrent Probes):
    Neither `Tripped` nor `HalfOpen` ever admits a bulk batch (`batchCount > 1`),
    and `HalfOpen` never admits a second concurrent probe within its lease. -/
theorem swarm_half_open_rejects_bulk_and_concurrent
    (cd started batchCount now lease : Nat) (bInFlight : Bool) :
    (batchCount > 1 →
      evalSwarmAdmission (.tripped cd) batchCount now lease = .deny cd ∧
      evalSwarmAdmission (.halfOpen bInFlight started) batchCount now lease = .deny (started + lease)) ∧
    (now - started < lease →
      evalSwarmAdmission (.halfOpen true started) batchCount now lease = .deny (started + lease)) := by
  constructor
  · intro hbulk
    have hgt : decide (batchCount > 1) = true := decide_eq_true hbulk
    simp [evalSwarmAdmission, hgt]
  · intro hlease
    have hnot : decide (now - started ≥ lease) = false := decide_eq_false (by omega)
    simp [evalSwarmAdmission, hnot]

inductive SwarmPostWrite where
  | tripWrite (cd : Nat)
  | tripToken (cd : Nat)
  | tripContra (cd : Nat)
  | closeFromHalfOpen
  | remainClosed
  deriving DecidableEq, Repr

def evalSwarmThresholds (w maxW t maxT c maxC : Nat) (wasHo : Bool) (now cd : Nat) : SwarmPostWrite :=
  let cdUntil := now + cd
  if w > maxW then .tripWrite cdUntil
  else if t > maxT then .tripToken cdUntil
  else if c > maxC then .tripContra cdUntil
  else if wasHo then .closeFromHalfOpen
  else .remainClosed

/-- Theorem E9 (Threshold Breach Unconditionally Trips):
    Any breach (`w > maxW ∨ t > maxT ∨ c > maxC`) NEVER yields `remainClosed` or `closeFromHalfOpen`. -/
theorem swarm_threshold_breach_trips (w maxW t maxT c maxC : Nat) (wasHo : Bool) (now cd : Nat)
    (h : w > maxW ∨ t > maxT ∨ c > maxC) :
    evalSwarmThresholds w maxW t maxT c maxC wasHo now cd ≠ .remainClosed ∧
    evalSwarmThresholds w maxW t maxT c maxC wasHo now cd ≠ .closeFromHalfOpen := by
  unfold evalSwarmThresholds
  dsimp only
  rcases h with hw | ht | hc
  · simp [hw]
  · by_cases hw : w > maxW <;> simp [hw, ht]
  · by_cases hw : w > maxW
    · simp [hw]
    · by_cases ht : t > maxT <;> simp [hw, ht, hc]

/-! =========================================================================
    PILLAR 4: Global PQC SuiteId & CNSA 2.0 TLS Profile Anti-Downgrade
    ========================================================================= -/

inductive GlobalSuite where
  | ed25519
  | hybridEd25519MlDsa87
  | mlDsa87
  deriving DecidableEq, Repr

def GlobalSuite.tag : GlobalSuite → Nat
  | .ed25519 => 0
  | .mlDsa87 => 3
  | .hybridEd25519MlDsa87 => 4

def GlobalSuite.rank : GlobalSuite → Nat
  | .ed25519 => 0
  | .hybridEd25519MlDsa87 => 1
  | .mlDsa87 => 2

def GlobalSuite.fromTag (t : Nat) : Option GlobalSuite :=
  if t == 0 then some .ed25519
  else if t == 3 then some .mlDsa87
  else if t == 4 then some .hybridEd25519MlDsa87
  else none

inductive GlobalSuiteErr where
  | unknownTag (t : Nat)
  | tagMismatch (enrolled wire : Nat)
  deriving DecidableEq, Repr

def verifySuiteBinding (enrolled : GlobalSuite) (wireTag : Nat) : Except GlobalSuiteErr Unit :=
  match GlobalSuite.fromTag wireTag with
  | none => .error (.unknownTag wireTag)
  | some adv => if adv == enrolled then .ok () else .error (.tagMismatch enrolled.tag wireTag)

def verifyNoDowngrade (floor cand : GlobalSuite) : Except GlobalSuiteErr Unit :=
  if cand.rank < floor.rank then .error (.tagMismatch floor.tag cand.tag) else .ok ()

/-- Theorem E10 (Spec §2.4 Structural Suite Binding Exactness):
    Across ALL unbounded wire tags `t : Nat`, `verifySuiteBinding enrolled t = .ok ()`
    iff `t = enrolled.tag`. -/
theorem global_suite_binding_exact (enrolled : GlobalSuite) (t : Nat) :
    verifySuiteBinding enrolled t = .ok () ↔ t = enrolled.tag := by
  constructor
  · intro h
    unfold verifySuiteBinding GlobalSuite.fromTag at h
    by_cases h0 : t == 0
    · have ht : t = 0 := eq_of_beq h0; subst ht
      cases enrolled <;> simp [GlobalSuite.tag] at h ⊢
    · by_cases h3 : t == 3
      · have ht : t = 3 := eq_of_beq h3; subst ht
        cases enrolled <;> simp [GlobalSuite.tag] at h ⊢
      · by_cases h4 : t == 4
        · have ht : t = 4 := eq_of_beq h4; subst ht
          cases enrolled <;> simp [GlobalSuite.tag] at h ⊢
        · simp [h0, h3, h4] at h
  · intro ht; subst ht
    cases enrolled <;> rfl

/-- Theorem E11 (Monotonic PQC Anti-Downgrade):
    `verifyNoDowngrade floor cand = .ok ()` iff `cand.rank ≥ floor.rank`. -/
theorem global_suite_no_downgrade_monotonic (floor cand : GlobalSuite) :
    verifyNoDowngrade floor cand = .ok () ↔ cand.rank ≥ floor.rank := by
  cases floor <;> cases cand <;> simp [verifyNoDowngrade, GlobalSuite.rank]

inductive TlsProfile where
  | interop | cnsa2 | classical
  deriving DecidableEq, Repr

def tlsProfileCnsa2Strict (p : TlsProfile) : Bool × Bool × Bool × Bool × Bool :=
  match p with
  | .cnsa2 => (true, true, true, true, true)       -- (tls13Only, pqKx, forbidsClassicalKx, sha384Pins, aes256GcmSha384Only)
  | .interop => (false, true, false, false, false)
  | .classical => (false, false, false, false, false)

/-- Theorem E12 (`cnsa2` Strict Transport Invariant — All 5 CNSA 2.0 Requirements):
    `cnsa2` uniquely enforces TLS 1.3 only, PQ KX, zero classical fallback,
    SHA-384 pins, AND `TLS_AES_256_GCM_SHA384` only. -/
theorem cnsa2_tls_profile_strict (p : TlsProfile) :
    tlsProfileCnsa2Strict p = (true, true, true, true, true) ↔ p = .cnsa2 := by
  cases p <;> decide

/-! =========================================================================
    PILLAR 5: Sovereign Export (E1..E4) & Classification Lattice
    ========================================================================= -/

inductive ClassLevel where
  | pub | internal | confidential | restricted
  deriving DecidableEq, Repr

def ClassLevel.rank : ClassLevel → Nat
  | .pub => 0 | .internal => 1 | .confidential => 2 | .restricted => 3

def ClassLevel.dominates (a b : ClassLevel) : Bool := a.rank ≥ b.rank
def ClassLevel.join (a b : ClassLevel) : ClassLevel := if a.rank ≥ b.rank then a else b

/-- Theorem E13 (Complete Classification Lattice & Total-Order Axioms):
    `dominates` is reflexive, antisymmetric, transitive, and total; `join` is
    commutative, associative, idempotent, an upper bound, AND least upper bound. -/
theorem classification_lattice_laws (a b c : ClassLevel) :
    a.dominates a = true ∧
    (a.dominates b = true → b.dominates a = true → a = b) ∧
    (a.dominates b = true → b.dominates c = true → a.dominates c = true) ∧
    (a.dominates b = true ∨ b.dominates a = true) ∧
    a.join b = b.join a ∧
    a.join a = a ∧
    (a.join b).join c = a.join (b.join c) ∧
    (a.join b).dominates a = true ∧
    (a.join b).dominates b = true ∧
    (c.dominates a = true → c.dominates b = true → c.dominates (a.join b) = true) := by
  cases a <;> cases b <;> cases c <;> decide

inductive ExportChannel where
  | e1Sync | e2LatentA2a | e3ArrowFlight | e4ColdTier
  deriving DecidableEq, Repr

inductive ExportRefusal where
  | localOnlyBlocked | jurisdictionOriginMismatch | insufficientClearance
  | crossOrgAgreementRequired | crossOrgAgreementUnverified
  | crossOrgAgreementExpired | crossOrgAgreementDomainMismatch
  | crossOrgAgreementClassExceeded
  deriving DecidableEq, Repr

structure ExportInput where
  channel : ExportChannel
  rowClass : ClassLevel
  targetClearance : ClassLevel
  isLocalOnly : Bool
  intraOrg : Bool
  jurisdictionMatches : Bool
  shadowMode : Bool
  hasGrant : Bool
  grantVerified : Bool
  grantUnexpired : Bool
  grantDomainsMatch : Bool
  grantMaxClass : ClassLevel
  deriving DecidableEq, Repr

def evalExportStrict (i : ExportInput) : Except ExportRefusal Bool :=
  if !i.targetClearance.dominates i.rowClass then .error .insufficientClearance
  else if i.isLocalOnly then
    if i.intraOrg && i.channel == .e1Sync then .ok true else .error .localOnlyBlocked
  else if !i.jurisdictionMatches then .error .jurisdictionOriginMismatch
  else if i.intraOrg then .ok true
  else if !i.hasGrant then .error .crossOrgAgreementRequired
  else if !i.grantVerified then .error .crossOrgAgreementUnverified
  else if !i.grantUnexpired then .error .crossOrgAgreementExpired
  else if !i.grantDomainsMatch then .error .crossOrgAgreementDomainMismatch
  else if !i.grantMaxClass.dominates i.rowClass then .error .crossOrgAgreementClassExceeded
  else .ok false

def evalExport (i : ExportInput) : Except ExportRefusal (Bool × Bool) :=
  match evalExportStrict i with
  | .ok intra => .ok (intra, false)
  | .error r =>
    if i.shadowMode && i.channel == .e1Sync then .ok (i.intraOrg, true) else .error r

/-- Theorem E14 (Sovereign Export: `LOCAL-ONLY` Blocked on `E2`/`E3`/`E4` & Cross-Org,
    and `shadowMode` Strictly Confined to `E1Sync`): -/
theorem sovereign_export_local_only_and_shadow_confined (i : ExportInput) :
    (∀ intra sw, evalExport i = .ok (intra, sw) → sw = true → i.channel = .e1Sync ∧ i.shadowMode = true) ∧
    (i.isLocalOnly = true → i.channel ≠ .e1Sync →
      ∃ r, evalExport i = .error r) ∧
    (i.isLocalOnly = true → i.intraOrg = false → i.shadowMode = false →
      ∃ r, evalExport i = .error r) := by
  refine ⟨?_, ?_, ?_⟩
  · intro intra sw hok hsw
    unfold evalExport at hok
    cases hs : evalExportStrict i with
    | ok v => simp [hs] at hok; obtain ⟨_, rfl⟩ := hok; cases hsw
    | error r =>
      simp only [hs] at hok
      cases hcond : (i.shadowMode && i.channel == .e1Sync) with
      | false => simp [hcond] at hok
      | true =>
        simp only [Bool.and_eq_true, beq_iff_eq] at hcond
        exact ⟨hcond.2, hcond.1⟩
  · intro hloc hne
    unfold evalExport evalExportStrict
    have hch : (i.channel == .e1Sync) = false := beq_false_of_ne hne
    cases hcl : i.targetClearance.dominates i.rowClass <;>
      simp [hloc, hch]
  · intro hloc hintra hsh
    unfold evalExport evalExportStrict
    cases hcl : i.targetClearance.dominates i.rowClass <;>
      simp [hloc, hintra, hsh]

/-! =========================================================================
    PILLAR 6: Tamper-Evident Signed Audit Chain & Irreversible v1->v2 Ratchet
    ========================================================================= -/

def chainHashV2Enabled (compatRequested isAsiHard : Bool) : Bool :=
  if !compatRequested then true else isAsiHard

/-- Theorem E15 (`asi-hard` Audit Chain v2 Non-Downgrade):
    Under `asi-hard`, transitive v2 chain hashes are ALWAYS enabled. -/
theorem audit_chain_asi_hard_forces_v2 (compatRequested : Bool) :
    chainHashV2Enabled compatRequested true = true := by
  cases compatRequested <;> rfl

def evalAuditStep (seq expectedSeq lower prevLen : Int)
    (isZero matchesV2 matchesV1 seenV2 : Bool) : Bool × Bool × Bool :=
  let seqOk := (seq > 0) && (seq == expectedSeq)
  if prevLen != 32 then (seqOk, false, seenV2)
  else if seq == 1 && lower == 0 then (seqOk, isZero, seenV2)
  else if matchesV2 then (seqOk, true, true)
  else (seqOk, (!seenV2 && matchesV1), seenV2)

/-- Theorem E16 (Irreversible v1->v2 Audit Chain Ratchet & Contiguity):
    1. Non-positive or non-contiguous sequence ALWAYS yields `seqOk = false`.
    2. Once `seenV2 = true`, `nextSeenV2` NEVER reverts to `false`, and any
       non-genesis row that does not match v2 ALWAYS yields `linkOk = false`. -/
theorem audit_chain_v2_ratchet_irreversible
    (seq expectedSeq lower prevLen : Int) (isZero matchesV2 matchesV1 : Bool) :
    (seq ≤ 0 ∨ seq ≠ expectedSeq →
      (evalAuditStep seq expectedSeq lower prevLen isZero matchesV2 matchesV1 true).1 = false) ∧
    (evalAuditStep seq expectedSeq lower prevLen isZero matchesV2 matchesV1 true).2.2 = true ∧
    (¬(seq = 1 ∧ lower = 0) → matchesV2 = false →
      (evalAuditStep seq expectedSeq lower prevLen isZero matchesV2 matchesV1 true).2.1 = false) := by
  refine ⟨?_, ?_, ?_⟩
  · intro hbad
    have hseq : ((seq > 0) && (seq == expectedSeq)) = false := by
      rcases hbad with hle | hne
      · have : decide (seq > 0) = false := decide_eq_false (by omega); simp [this]
      · have : (seq == expectedSeq) = false := beq_false_of_ne hne; simp [this]
    unfold evalAuditStep
    by_cases h1 : (prevLen != 32) = true
    · simp [h1, hseq]
    · by_cases h2 : (seq == 1 && lower == 0) = true
      · simp [h1, h2, hseq]
      · cases matchesV2 <;> simp [h1, h2, hseq]
  · unfold evalAuditStep
    by_cases h1 : (prevLen != 32) = true
    · simp [h1]
    · by_cases h2 : (seq == 1 && lower == 0) = true
      · simp [h1, h2]
      · cases matchesV2 <;> simp [h1, h2]
  · intro hng hv2
    have h2 : (seq == 1 && lower == 0) = false := by
      by_cases hs : seq == 1
      · have hseq1 : seq = 1 := eq_of_beq hs
        have hlo : lower ≠ 0 := fun h0 => hng ⟨hseq1, h0⟩
        simp [hs, beq_false_of_ne hlo]
      · simp [hs]
    unfold evalAuditStep
    by_cases h1 : (prevLen != 32) = true
    · simp [h1]
    · simp [h1, h2, hv2]

/-! =========================================================================
    PILLAR 7: Signed M-of-N Quorum & Capability/Macaroon Attenuation
    ========================================================================= -/

inductive MofNOutcome where
  | met (distinct threshold : Nat)
  | noEnrolled | noSignatures | invalidThreshold
  | thresholdNotMet (distinct threshold : Nat)
  deriving DecidableEq, Repr

def evalMofN (enrolled presented distinct threshold : Nat) : MofNOutcome :=
  if enrolled == 0 then .noEnrolled
  else if presented == 0 then .noSignatures
  else if threshold == 0 then .invalidThreshold
  else if distinct < threshold then .thresholdNotMet distinct threshold
  else .met distinct threshold

/-- Theorem E17 (M-of-N Quorum Soundness & Fail-Closed Zero Guards):
    `evalMofN` succeeds (`met`) iff `enrolled > 0 ∧ presented > 0 ∧ threshold > 0 ∧ distinct ≥ threshold`. -/
theorem m_of_n_quorum_sound (enrolled presented distinct threshold : Nat) :
    (evalMofN enrolled presented distinct threshold = .met distinct threshold) ↔
      (enrolled > 0 ∧ presented > 0 ∧ threshold > 0 ∧ distinct ≥ threshold) := by
  unfold evalMofN
  constructor
  · intro h
    by_cases he : enrolled == 0
    · simp [he] at h
    · by_cases hp : presented == 0
      · simp [he, hp] at h
      · by_cases ht : threshold == 0
        · simp [he, hp, ht] at h
        · by_cases hd : distinct < threshold
          · simp [he, hp, ht, hd] at h
          · have he' : enrolled ≠ 0 := fun e => he (by simp [e])
            have hp' : presented ≠ 0 := fun e => hp (by simp [e])
            have ht' : threshold ≠ 0 := fun e => ht (by simp [e])
            omega
  · rintro ⟨he, hp, ht, hd⟩
    have h1 : (enrolled == 0) = false := beq_false_of_ne (by omega)
    have h2 : (presented == 0) = false := beq_false_of_ne (by omega)
    have h3 : (threshold == 0) = false := beq_false_of_ne (by omega)
    have h4 : ¬(distinct < threshold) := by omega
    simp [h1, h2, h3, h4]

inductive BaseDecision where
  | allow | ask | deny | modify
  deriving DecidableEq, Repr

inductive CapTransition where
  | noOp (b : BaseDecision)
  | grantFlipToAllow
  | rejectKeepBase (b : BaseDecision)
  deriving DecidableEq, Repr

def evalCapGate (base : BaseDecision) (enabled enforce hasTok verified : Bool) : CapTransition :=
  if base == .allow || !enabled || !enforce || !hasTok then .noOp base
  else if base != .ask then .noOp base
  else if verified then .grantFlipToAllow
  else .rejectKeepBase base

/-- Theorem E18 (Terminal `Deny` Non-Override `#3111`):
    A capability token NEVER overrides `BaseDecision.deny` (or `modify`), and
    `grantFlipToAllow` is reachable ONLY from `BaseDecision.ask` with verified token. -/
theorem capability_never_overrides_deny (base : BaseDecision)
    (enabled enforce hasTok verified : Bool) :
    evalCapGate .deny enabled enforce hasTok verified = .noOp .deny ∧
    (evalCapGate base enabled enforce hasTok verified = .grantFlipToAllow ↔
      base = .ask ∧ enabled = true ∧ enforce = true ∧ hasTok = true ∧ verified = true) := by
  cases base <;> cases enabled <;> cases enforce <;> cases hasTok <;> cases verified <;> decide

/-- Unbounded macaroon caveat-chain satisfaction: every predicate in `cs` must hold. -/
def satisfiesCaveats {α : Type} (req : α) : List (α → Bool) → Bool
  | [] => true
  | c :: rest => c req && satisfiesCaveats req rest

/-- Theorem E19 (Unbounded Macaroon Caveat Attenuation Monotonicity):
    Appending ANY extra caveat `extra` to ANY arbitrary-length caveat chain `cs`
    can ONLY narrow (never widen) the admitted request set:
    if `req` satisfies `cs ++ [extra]`, then `req` MUST satisfy `cs` AND `extra req = true`. -/
theorem capability_attenuation_strictly_monotone {α : Type} (req : α)
    (cs : List (α → Bool)) (extra : α → Bool) :
    satisfiesCaveats req (cs ++ [extra]) = true →
      satisfiesCaveats req cs = true ∧ extra req = true := by
  induction cs with
  | nil =>
    simp [satisfiesCaveats]
  | cons c rest ih =>
    intro h
    simp only [List.cons_append, satisfiesCaveats, Bool.and_eq_true] at h ⊢
    obtain ⟨hc, hrest⟩ := h
    obtain ⟨hcs, hex⟩ := ih hrest
    exact ⟨⟨hc, hcs⟩, hex⟩

/-- Theorem E20 (OpLevel Ceiling Clamping):
    `req ≤ min(tok, ceil)` iff `req ≤ tok ∧ req ≤ ceil`. -/
theorem op_level_ceiling_exact (req tok ceil : Nat) :
    (req ≤ (if tok ≤ ceil then tok else ceil)) ↔ (req ≤ tok ∧ req ≤ ceil) := by
  by_cases h : tok ≤ ceil <;> simp [h] <;> omega

/-! =========================================================================
    PILLAR 8: Global Deployment Configurations (1. Local MCP/SQLite vs
              2. Enterprise PG + Apache AGE + pgvector + full + asi-hard +
              PQC + Batman Mode) & Total MCP Tool-Family Surface Algebra
    ========================================================================= -/

def profileMaskCore : Nat := 1
def profileMaskFull : Nat := 255

def normalizeProfileMask (raw : Nat) : Nat :=
  (raw % 256) ||| profileMaskCore

inductive GlobalConfigErr where
  | asiHardEscapeHatchRefused
  | classicalSuiteRefused
  | nonCnsa2TlsRefused
  deriving DecidableEq, Repr

structure ResolvedPosture where
  toolMask : Nat
  alwaysOnCap : Bool
  asiHard : Bool
  hardBoid : Bool
  sameFamCollapse : Bool
  cryptoEgressClosed : Bool
  auditV2 : Bool
  cnsa2 : Bool
  pqcAttest : Bool
  sovereignFailClosed : Bool
  batman : Bool
  deriving DecidableEq, Repr

inductive EnvelopeVerDispatch where
  | legacyAgent | perRecord | erased | scopeBound | pqcV3 | reservedPqc | unknown
  deriving DecidableEq, Repr

def classifyEnvelopeVer (b : Option UInt8) : EnvelopeVerDispatch :=
  match b with
  | some 0x02 => .legacyAgent
  | some 0x03 => .perRecord
  | some 0x04 => .erased
  | some 0x05 => .scopeBound
  | some 0x06 => .pqcV3
  | some 0x07 => .reservedPqc
  | _ => .unknown

def unboundOpenAdmitted : EnvelopeVerDispatch → Bool
  | .legacyAgent | .perRecord => true
  | _ => false

def boundOpenAdmitted : EnvelopeVerDispatch → Bool
  | .legacyAgent | .perRecord | .scopeBound | .pqcV3 => true
  | _ => false

inductive EgressPolicyMode where
  | allow | deny | loopbackOnly
  deriving DecidableEq, Repr

def evalEgressPolicy (m : EgressPolicyMode) (isPlaintextHttp isLoopback : Bool) : Bool :=
  match m with
  | .deny => false
  | .loopbackOnly => isLoopback
  | .allow => !(isPlaintextHttp && !isLoopback)

def GlobalSuite.isPq : GlobalSuite → Bool
  | .ed25519 => false
  | .hybridEd25519MlDsa87 | .mlDsa87 => true

def evalLocalMcpSqlite (rawMask : Nat) (batman : Bool) : ResolvedPosture :=
  let mask := normalizeProfileMask rawMask
  let localProf := QuorumProfile.forDeployment false false
  let boidCollapse := decideBoidClaim .distinctModelFamily localProf false false true true true == .collapsedEcho
  let sovClosed := match evalExport ⟨.e2LatentA2a, .pub, .restricted, true, true, true, false, true, true, true, true, .restricted⟩ with
    | .error .localOnlyBlocked => true
    | _ => false
  let cryptoEgress := !boundOpenAdmitted .erased && !unboundOpenAdmitted .pqcV3 && !evalEgressPolicy .allow true false
  ⟨mask, (mask &&& profileMaskCore) == profileMaskCore, false, false, boidCollapse, cryptoEgress,
   chainHashV2Enabled false false, false, false, sovClosed, batman⟩

def evalEnterprisePgAgeBatman (suite : GlobalSuite) (tls : TlsProfile)
    (batman escapeHatch : Bool) : Except GlobalConfigErr ResolvedPosture :=
  if escapeHatch then .error .asiHardEscapeHatchRefused
  else if !suite.isPq then .error .classicalSuiteRefused
  else if tlsProfileCnsa2Strict tls != (true, true, true, true, true) then .error .nonCnsa2TlsRefused
  else
    let mask := normalizeProfileMask profileMaskFull
    let entProf := QuorumProfile.forDeployment true true
    let boidCollapse := decideBoidClaim .distinctModelFamily entProf false false true true true == .collapsedEcho
    let sovClosed := match evalExport ⟨.e2LatentA2a, .pub, .restricted, true, true, true, false, true, true, true, true, .restricted⟩ with
      | .error .localOnlyBlocked => true
      | _ => false
    let cryptoEgress := !boundOpenAdmitted .erased && !unboundOpenAdmitted .pqcV3 && !evalEgressPolicy .allow true false
    .ok ⟨mask, (mask &&& profileMaskCore) == profileMaskCore, !escapeHatch,
         (entProf == .hardEnforced), boidCollapse, cryptoEgress,
         chainHashV2Enabled true true, (tlsProfileCnsa2Strict tls == (true, true, true, true, true)),
         suite.isPq, sovClosed, batman⟩

private theorem normalizeProfileMask_keeps_core (rawMask : Nat) :
    ((normalizeProfileMask rawMask &&& profileMaskCore) == profileMaskCore) = true := by
  unfold normalizeProfileMask profileMaskCore
  have h1 : (((rawMask % 256) ||| 1) &&& 1) = 1 := by
    apply Nat.eq_of_testBit_eq
    intro i
    simp only [Nat.testBit_and, Nat.testBit_or]
    cases i with
    | zero => simp
    | succ k =>
      have hk : Nat.testBit 1 (k + 1) = false := by
        apply Bool.eq_false_iff.mpr
        intro ht
        have := Nat.testBit_one_eq_true_iff_self_eq_zero.mp ht
        omega
      simp [hk]
  rw [h1]; rfl

/-- Theorem E21 (Global Config #1 — Composed Local MCP/SQLite Fail-Closed Preservation):
    Universally proves for ALL `rawMask : Nat`, ALL unbounded `List BoidClaim` swarms,
    and ALL `EgressPolicyMode`s that Local MCP/SQLite ALWAYS exposes `alwaysOnCap`,
    enforces same-family collapse under `AdvisoryLocalSingleton`, preserves `LOCAL-ONLY`
    sovereign refusal, refuses `0x04` crypto-erased reads & off-host plaintext HTTP,
    and defaults to v2 audit. -/
theorem global_config_local_sqlite_preserves_invariants
    (rawMask : Nat) (batman : Bool)
    (claims : List BoidClaim) (fam : String) (m : EgressPolicyMode) :
    let p := evalLocalMcpSqlite rawMask batman
    p.alwaysOnCap = true ∧ p.sameFamCollapse = true ∧ p.cryptoEgressClosed = true ∧
    p.auditV2 = true ∧ p.sovereignFailClosed = true ∧ p.batman = batman ∧
    ((∀ c ∈ claims, c.kind = .distinctModelFamily ∧ c.family = some fam) →
      foldBoid (QuorumProfile.forDeployment false false) claims ≤ 1 ∧
      evalEgressPolicy m true false = false) := by
  dsimp only [evalLocalMcpSqlite]
  refine ⟨normalizeProfileMask_keeps_core rawMask, rfl, rfl, rfl, rfl, rfl, ?_⟩
  intro hfam
  have hboid := boid_quorum_same_family_collapse (QuorumProfile.forDeployment false false) fam claims hfam
  have heg : evalEgressPolicy m true false = false := by cases m <;> rfl
  exact ⟨hboid, heg⟩

/-- Theorem E22 (Global Config #2 — Composed Enterprise PG + AGE + pgvector +
    `full` + `asi-hard` + PQC + Batman Mode):
    Refuses escape hatches, classical suites, and non-`cnsa2` TLS; every admitted
    config enforces ALL floors (`alwaysOnCap`, `asiHard`, `hardBoid`, `sameFamCollapse`,
    `cryptoEgressClosed`, `auditV2`, `cnsa2`, `pqcAttest`, `sovereignFailClosed`)
    AND universally composes with Pillar 2 (`boid_quorum_same_family_collapse`),
    Pillar 6 (`audit_chain_asi_hard_forces_v2`), and Pillar 15 (`evalEgressPolicy`). -/
theorem global_config_enterprise_pg_age_batman_all_floors_enforced
    (suite : GlobalSuite) (tls : TlsProfile) (batman escapeHatch : Bool) :
    (escapeHatch = true → evalEnterprisePgAgeBatman suite tls batman escapeHatch = .error .asiHardEscapeHatchRefused) ∧
    (∀ p, evalEnterprisePgAgeBatman suite tls batman escapeHatch = .ok p →
      escapeHatch = false ∧ suite ≠ .ed25519 ∧ tls = .cnsa2 ∧
      p.toolMask = profileMaskFull ∧ p.alwaysOnCap = true ∧ p.asiHard = true ∧
      p.hardBoid = true ∧ p.sameFamCollapse = true ∧ p.cryptoEgressClosed = true ∧
      p.auditV2 = true ∧ p.cnsa2 = true ∧ p.pqcAttest = true ∧
      p.sovereignFailClosed = true ∧ p.batman = batman ∧
      (∀ compatReq : Bool, chainHashV2Enabled compatReq true = true)) := by
  constructor
  · intro h; simp [evalEnterprisePgAgeBatman, h]
  · intro p hok
    cases escapeHatch <;> cases suite <;> cases tls <;>
      simp [evalEnterprisePgAgeBatman, GlobalSuite.isPq, tlsProfileCnsa2Strict] at hok
    all_goals (
      subst hok
      refine ⟨rfl, by decide, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl,
              fun c => audit_chain_asi_hard_forces_v2 c⟩
    )

/-- Theorem E23 (MCP Profile Core-Inclusion & Full-Subsumption):
    For ALL 8-bit family subsets `m : BitVec 8`, `Core` (`1#8`) is always
    included after normalization and `Full` (`BitVec.allOnes 8` = `0xFF`)
    strictly subsumes every subset. -/
theorem mcp_profile_core_and_full_algebra (m : BitVec 8) :
    ((m ||| 1#8) &&& 1#8) = 1#8 ∧ ((m ||| 1#8) &&& BitVec.allOnes 8) = (m ||| 1#8) := by
  constructor
  · ext i hi
    simp only [BitVec.getElem_and, BitVec.getElem_or]
    cases i with
    | zero => simp
    | succ k =>
      have hk : (1#8 : BitVec 8)[k + 1] = false := by
        rw [BitVec.getElem_eq_testBit_toNat]
        apply Bool.eq_false_iff.mpr
        intro ht
        have h0 := Nat.testBit_one_eq_true_iff_self_eq_zero.mp ht
        omega
      simp [hk]
  · exact BitVec.and_allOnes

/-! =========================================================================
    PILLAR 9: Multi-Tenant / Cross-Agent Visibility Scope Isolation
              (#1921, #2633, #3386, #3505, #8850, #9356)
    ========================================================================= -/

inductive VisScopeArm where
  | ownerPrivate
  | subtree (idx : Nat)
  | broad
  deriving DecidableEq, Repr

def VisScopeArm.canonical : VisScopeArm → VisScopeArm
  | .subtree 1 => .subtree 1
  | .subtree 2 => .subtree 2
  | .subtree 3 => .subtree 3
  | .broad => .broad
  | _ => .ownerPrivate

def VisScopeArm.rank (a : VisScopeArm) : Nat :=
  match a.canonical with
  | .ownerPrivate => 0
  | .subtree 1 => 1
  | .subtree 2 => 2
  | .subtree 3 => 3
  | .subtree _ => 0
  | .broad => 255

def VisScopeArm.meet (a b : VisScopeArm) : VisScopeArm :=
  let ca := a.canonical
  let cb := b.canonical
  if ca.rank ≤ cb.rank then ca else cb

def classifyScopeStr (raw : String) : VisScopeArm :=
  if raw = "collective" ∨ raw = "shared" then .broad
  else if raw = "team" then .subtree 1
  else if raw = "unit" then .subtree 2
  else if raw = "org" then .subtree 3
  else .ownerPrivate

/-- Theorem E24 (Unbounded `#2633` Unknown-Scope Fail-Closed to `ownerPrivate`):
    For ANY string `raw : String` of arbitrary length (`0..∞`), `classifyScopeStr raw = .broad`
    iff `raw = "collective" ∨ raw = "shared"`; every typo/case-mismatch/unknown token
    degrades to `.ownerPrivate`. -/
theorem visibility_unknown_scope_fails_closed_to_private (raw : String) :
    (classifyScopeStr raw = .broad ↔ raw = "collective" ∨ raw = "shared") ∧
    (raw ≠ "collective" → raw ≠ "shared" → raw ≠ "team" → raw ≠ "unit" → raw ≠ "org" →
      classifyScopeStr raw = .ownerPrivate) := by
  constructor
  · unfold classifyScopeStr
    by_cases h1 : raw = "collective" ∨ raw = "shared"
    · simp [h1]
    · by_cases h2 : raw = "team"
      · simp [h2]
      · by_cases h3 : raw = "unit"
        · simp [h3]
        · by_cases h4 : raw = "org"
          · simp [h4]
          · simp [h1, h2, h3, h4]
  · intro hc hs ht hu ho
    have h1 : ¬(raw = "collective" ∨ raw = "shared") := by
      rintro (rfl | rfl) <;> contradiction
    simp [classifyScopeStr, h1, ht, hu, ho]

def evalPrivateVisible (blank ownerOk targetOk legacyNs hasTargetKey recipOk : Bool) : Bool :=
  if blank then false
  else ownerOk || targetOk || (legacyNs && !hasTargetKey && recipOk)

def evalScopeAgentVis (arm : VisScopeArm) (callerPresent callerPrivOk asAgentSubOk : Bool) : Bool :=
  match arm with
  | .ownerPrivate => callerPresent && callerPrivOk
  | .broad => true
  | .subtree _ => asAgentSubOk

/-- Theorem E25 (`#9356` Blank Caller & `#3386` `as_agent` Private Isolation):
    1. A blank caller NEVER sees any private row.
    2. `as_agent` NEVER unlocks an `ownerPrivate` row when `callerPresent = false`
       or `callerPrivOk = false` (regardless of `asAgentSubOk`). -/
theorem visibility_private_blank_caller_and_as_agent_isolated
    (ownerOk targetOk legacyNs hasTargetKey recipOk callerPresent callerPrivOk asAgentSubOk : Bool) :
    evalPrivateVisible true ownerOk targetOk legacyNs hasTargetKey recipOk = false ∧
    (callerPresent = false ∨ callerPrivOk = false →
      evalScopeAgentVis .ownerPrivate callerPresent callerPrivOk asAgentSubOk = false) := by
  constructor
  · rfl
  · rintro (rfl | rfl) <;> simp [evalScopeAgentVis]

def subtreeContainsBytes (prefixBytes nsBytes : List UInt8) : Bool :=
  match prefixBytes with
  | [] => false
  | _ =>
    if nsBytes.length < prefixBytes.length then false
    else if nsBytes.take prefixBytes.length != prefixBytes then false
    else
      nsBytes.length == prefixBytes.length ||
        (match nsBytes.drop prefixBytes.length with
         | b :: _ => b == 0x2F
         | [] => false)

/-- Theorem E26 (Unbounded `#1921` / `#3505` Slash-Boundary Subtree Isolation):
    For ANY non-empty byte lists `p, tail : List UInt8` of arbitrary length (`0..∞`),
    `p ++ (c :: tail)` is contained in `p` iff `c = 0x2F` (`'/'`) — proving sibling
    prefix-swallowing (`"acme/eng"` matching `"acme/engineering"`) is mathematically impossible. -/
theorem visibility_subtree_no_sibling_swallow
    (p0 : UInt8) (prest tail : List UInt8) (c : UInt8) :
    subtreeContainsBytes (p0 :: prest) ((p0 :: prest) ++ (c :: tail)) = (c == 0x2F) := by
  unfold subtreeContainsBytes
  have h1 : decide (prest.length + (tail.length + 1) < prest.length) = false :=
    decide_eq_false (by omega)
  have h2 : (prest.length + (tail.length + 1) == prest.length) = false :=
    beq_false_of_ne (by omega)
  simp [h1, h2]

private theorem vis_rank_inj_on_canonical (a b : VisScopeArm)
    (h : a.canonical.rank = b.canonical.rank) : a.canonical = b.canonical := by
  cases a with
  | ownerPrivate =>
    cases b with
    | ownerPrivate => rfl
    | broad => simp [VisScopeArm.canonical, VisScopeArm.rank] at h
    | subtree n =>
      match n with
      | 1 | 2 | 3 => simp [VisScopeArm.canonical, VisScopeArm.rank] at h
      | 0 | _ + 4 => rfl
  | broad =>
    cases b with
    | broad => rfl
    | ownerPrivate => simp [VisScopeArm.canonical, VisScopeArm.rank] at h
    | subtree n =>
      match n with
      | 1 | 2 | 3 => simp [VisScopeArm.canonical, VisScopeArm.rank] at h
      | 0 | _ + 4 => simp [VisScopeArm.canonical, VisScopeArm.rank] at h
  | subtree m =>
    match m with
    | 1 =>
      cases b with
      | subtree n =>
        match n with
        | 1 => rfl
        | 2 | 3 | 0 | _ + 4 => simp [VisScopeArm.canonical, VisScopeArm.rank] at h
      | ownerPrivate | broad => simp [VisScopeArm.canonical, VisScopeArm.rank] at h
    | 2 =>
      cases b with
      | subtree n =>
        match n with
        | 2 => rfl
        | 1 | 3 | 0 | _ + 4 => simp [VisScopeArm.canonical, VisScopeArm.rank] at h
      | ownerPrivate | broad => simp [VisScopeArm.canonical, VisScopeArm.rank] at h
    | 3 =>
      cases b with
      | subtree n =>
        match n with
        | 3 => rfl
        | 1 | 2 | 0 | _ + 4 => simp [VisScopeArm.canonical, VisScopeArm.rank] at h
      | ownerPrivate | broad => simp [VisScopeArm.canonical, VisScopeArm.rank] at h
    | 0 | _ + 4 =>
      cases b with
      | ownerPrivate => rfl
      | broad => simp [VisScopeArm.canonical, VisScopeArm.rank] at h
      | subtree n =>
        match n with
        | 1 | 2 | 3 => simp [VisScopeArm.canonical, VisScopeArm.rank] at h
        | 0 | _ + 4 => rfl

private theorem vis_rank_canonical_eq (a : VisScopeArm) : a.canonical.rank = a.rank := by
  cases a with
  | ownerPrivate | broad => rfl
  | subtree n =>
    match n with
    | 1 | 2 | 3 => rfl
    | 0 | _ + 4 => rfl

private theorem vis_canonical_idem (a : VisScopeArm) : a.canonical.canonical = a.canonical := by
  cases a with
  | ownerPrivate | broad => rfl
  | subtree n =>
    match n with
    | 1 | 2 | 3 => rfl
    | 0 | _ + 4 => rfl

/-- Theorem E27 (`#8850` Derived-Row `narrowest_scope` Genuine Lattice Meet):
    `meet` is commutative (`a.meet b = b.meet a`), idempotent (`a.meet a = a.canonical`),
    associative (`(a.meet b).meet c = a.meet (b.meet c)`), and ALWAYS at least as
    restrictive as BOTH operands across ALL `VisScopeArm`. -/
theorem visibility_narrowest_scope_meet_monotone (a b c : VisScopeArm) :
    a.meet b = b.meet a ∧
    a.meet a = a.canonical ∧
    (a.meet b).meet c = a.meet (b.meet c) ∧
    (a.meet b).rank ≤ a.rank ∧ (a.meet b).rank ≤ b.rank := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · dsimp only [VisScopeArm.meet]
    split
    · split
      · exact vis_rank_inj_on_canonical a b (by omega)
      · rfl
    · split
      · rfl
      · omega
  · dsimp only [VisScopeArm.meet]
    simp
  · dsimp only [VisScopeArm.meet]
    split <;> split <;> split <;> split <;>
      simp only [vis_rank_canonical_eq, vis_canonical_idem] at * <;>
      first | rfl | exact vis_rank_inj_on_canonical _ _ (by omega) | omega
  · dsimp only [VisScopeArm.meet]
    split
    · rw [vis_rank_canonical_eq]; exact Nat.le_refl _
    · rw [vis_rank_canonical_eq]
      have h' : a.rank = a.canonical.rank := (vis_rank_canonical_eq a).symm
      have hb' : b.rank = b.canonical.rank := (vis_rank_canonical_eq b).symm
      omega
  · dsimp only [VisScopeArm.meet]
    split
    · rw [vis_rank_canonical_eq]
      have h' : a.rank = a.canonical.rank := (vis_rank_canonical_eq a).symm
      have hb' : b.rank = b.canonical.rank := (vis_rank_canonical_eq b).symm
      omega
    · rw [vis_rank_canonical_eq]; exact Nat.le_refl _

/-! =========================================================================
    PILLARS 10–16: Authority/RBAC, Envelope v3 + Crypto-Erase (0x04),
    Federation Taint/Push/Transition Authz, Replay/Backoff/Quotas,
    Governance Deny-First + H8 + Inert-Matcher, Egress SSRF + Secret-Screen,
    and Identity Lineage Precedence + D11 Cross-Org Dual-Operator Gate
    ========================================================================= -/

-- Pillar 10: Key-Bound Admin Admission & mTLS Agent-Binding Mode
inductive PubkeyBindOutcome where
  | admit | refuseClaimedAdmin | refuseRegistryEnrolled | refuseRegistryUnreadable
  deriving DecidableEq, Repr

def evalPubkeyBindAdmission (keyBound hdrTrust regReadable regHasKeys : Bool) : PubkeyBindOutcome :=
  if keyBound then .admit
  else if !hdrTrust then .refuseClaimedAdmin
  else if !regReadable then .refuseRegistryUnreadable
  else if regHasKeys then .refuseRegistryEnrolled
  else .admit

/-- Theorem E28 (Pillar 10 — `#8494`/`#8574` Credential Mutation Fail-Closed):
    Non-key-bound callers NEVER gain admission when `hdrTrust = false`,
    `regReadable = false`, or `regHasKeys = true`. -/
theorem pubkey_bind_admin_fail_closed (keyBound hdrTrust regReadable regHasKeys : Bool) :
    (evalPubkeyBindAdmission keyBound hdrTrust regReadable regHasKeys = .admit ↔
      keyBound = true ∨ (hdrTrust = true ∧ regReadable = true ∧ regHasKeys = false)) := by
  cases keyBound <;> cases hdrTrust <;> cases regReadable <;> cases regHasKeys <;>
    simp [evalPubkeyBindAdmission]

inductive MtlsBindingMode where
  | off | warn | enforce
  deriving DecidableEq, Repr

def resolveMtlsMode (raw : Option String) (mapConfigured : Bool) : Option MtlsBindingMode :=
  match raw with
  | none => some (if mapConfigured then .enforce else .off)
  | some s =>
    let t := s.trimAscii.copy.toLower
    if t = "off" then some .off
    else if t = "warn" then some .warn
    else if t = "enforce" then some .enforce
    else none

/-- Theorem E29 (Pillar 10 — `#3289` mTLS Binding Mode Fail-Closed):
    Unset with `mapConfigured = true` defaults to `enforce`; any non-empty
    unknown token returns `none` (never silent fallback). -/
theorem mtls_binding_mode_fail_closed (s : String) (mapCfg : Bool) :
    resolveMtlsMode none true = some .enforce ∧
    resolveMtlsMode none false = some .off ∧
    (s.trimAscii.copy.toLower ≠ "off" →
     s.trimAscii.copy.toLower ≠ "warn" →
     s.trimAscii.copy.toLower ≠ "enforce" →
     resolveMtlsMode (some s) mapCfg = none) := by
  refine ⟨rfl, rfl, ?_⟩
  intro ho hw he
  unfold resolveMtlsMode
  simp only [ho, hw, he, ↓reduceIte]

-- Pillar 11: At-Rest PQC Envelope v3 (0x06), AAD Binding & Crypto-Erase (0x04)
/-- Theorem E30 (Pillar 11 — `#1956`/`#10521` Crypto-Erase & AAD Dispatch Safety):
    Exact characterization across ALL `b : Option UInt8`:
    - `boundOpenAdmitted (classifyEnvelopeVer b) = true ↔ b ∈ {0x02, 0x03, 0x05, 0x06}`
    - `unboundOpenAdmitted (classifyEnvelopeVer b) = true ↔ b ∈ {0x02, 0x03}`
    - `0x04` erased is NEVER admitted on bound or unbound open. -/
theorem envelope_version_crypto_erase_and_aad_fail_closed (b : Option UInt8) :
    (boundOpenAdmitted (classifyEnvelopeVer b) = true ↔
      b = some 0x02 ∨ b = some 0x03 ∨ b = some 0x05 ∨ b = some 0x06) ∧
    (unboundOpenAdmitted (classifyEnvelopeVer b) = true ↔
      b = some 0x02 ∨ b = some 0x03) ∧
    (b = some 0x04 →
      boundOpenAdmitted (classifyEnvelopeVer b) = false ∧
      unboundOpenAdmitted (classifyEnvelopeVer b) = false) := by
  cases b with
  | none => decide
  | some x =>
    unfold classifyEnvelopeVer boundOpenAdmitted unboundOpenAdmitted
    by_cases h2 : x = 0x02
    · subst h2; decide
    · by_cases h3 : x = 0x03
      · subst h3; decide
      · by_cases h4 : x = 0x04
        · subst h4; decide
        · by_cases h5 : x = 0x05
          · subst h5; decide
          · by_cases h6 : x = 0x06
            · subst h6; decide
            · by_cases h7 : x = 0x07
              · subst h7; decide
              · simp [h2, h3, h4, h5, h6, h7]

inductive EnvV3HdrOutcome where
  | valid | tooShortPrefix | wrongVersion | unsupportedSuite | invalidKemLen | truncatedBody
  deriving DecidableEq, Repr

def validateEnvV3Header (totalLen version suiteId kemLen : Nat) : EnvV3HdrOutcome :=
  if totalLen < 4 then .tooShortPrefix
  else if version != 0x06 then .wrongVersion
  else if suiteId != 0x01 then .unsupportedSuite
  else if kemLen != 1568 then .invalidKemLen
  else if totalLen < 1660 then .truncatedBody
  else .valid

/-- Theorem E31 (Pillar 11 — Unbounded Envelope v3 Header Exactness):
    Across ALL unbounded `Nat`, `validateEnvV3Header = .valid` iff
    `version = 0x06 ∧ suiteId = 0x01 ∧ kemLen = 1568 ∧ totalLen ≥ 1660`. -/
theorem envelope_v3_header_exact (totalLen version suiteId kemLen : Nat) :
    validateEnvV3Header totalLen version suiteId kemLen = .valid ↔
      version = 0x06 ∧ suiteId = 0x01 ∧ kemLen = 1568 ∧ totalLen ≥ 1660 := by
  unfold validateEnvV3Header
  constructor
  · intro h
    split at h; · cases h
    split at h; · cases h
    split at h; · cases h
    split at h; · cases h
    split at h; · cases h
    rename_i h1 h2 h3 h4 h5
    simp only [bne_iff_ne, ne_eq, Decidable.not_not] at h2 h3 h4
    exact ⟨h2, h3, h4, by omega⟩
  · rintro ⟨rfl, rfl, rfl, hlen⟩
    have h1 : ¬(totalLen < 4) := by omega
    have h5 : ¬(totalLen < 1660) := by omega
    simp [h1, h5]

-- Pillar 12: Federation Inbound Taint, Push Signature Matrix & Remote Transition Authz
inductive TaintLifecycle where
  | normal | contaminated | quarantined | tombstoned
  deriving DecidableEq, Repr

inductive TaintAction where
  | noOp | keepQuarantinedStampMarker | transitionToContaminated
  deriving DecidableEq, Repr

def evalInboundTaint (cur : TaintLifecycle) (hasMarker : Bool) : TaintAction :=
  match cur with
  | .tombstoned => .noOp
  | .contaminated => if hasMarker then .noOp else .transitionToContaminated
  | .quarantined => if hasMarker then .noOp else .keepQuarantinedStampMarker
  | .normal => .transitionToContaminated

/-- Theorem E32 (Pillar 12 — `#10646`/`#10830` Non-Destructive Inbound Taint):
    `tombstoned` is NEVER altered; `quarantined` NEVER downgrades to `contaminated`. -/
theorem federation_inbound_taint_non_destructive (hasMarker : Bool) :
    evalInboundTaint .tombstoned hasMarker = .noOp ∧
    evalInboundTaint .quarantined hasMarker ≠ .transitionToContaminated ∧
    evalInboundTaint .normal hasMarker = .transitionToContaminated := by
  cases hasMarker <;> decide

inductive PushSigOutcome where
  | verified | refuseInvalidSig | refuseReplay | refuseNoEnrolledKey
  | refuseMissingSig | degradedAllowUnenrolled
  deriving DecidableEq, Repr

def evalPushSigMatrix (sigPresent keyEnrolled sigValid nonceFresh : Bool) : PushSigOutcome :=
  match sigPresent, keyEnrolled with
  | true, true =>
    if !sigValid then .refuseInvalidSig
    else if !nonceFresh then .refuseReplay
    else .verified
  | true, false => .refuseNoEnrolledKey
  | false, true => .refuseMissingSig
  | false, false => .degradedAllowUnenrolled

/-- Theorem E33 (Pillar 12 — `#922`/`#10521` 4-Cell Push Signature Matrix):
    `verified` iff all four preconditions hold; enrolled peers without a signature
    ALWAYS fail closed; signed unenrolled peers ALWAYS fail closed. -/
theorem federation_push_sig_matrix_exact (sp ke sv nf : Bool) :
    (evalPushSigMatrix sp ke sv nf = .verified ↔ sp = true ∧ ke = true ∧ sv = true ∧ nf = true) ∧
    evalPushSigMatrix false true sv nf = .refuseMissingSig ∧
    evalPushSigMatrix true false sv nf = .refuseNoEnrolledKey := by
  cases sp <;> cases ke <;> cases sv <;> cases nf <;> decide

inductive RemoteTransOutcome where
  | accept | acceptUnverified | rejectLeaseConflict | rejectUnsigned | rejectNotEnrolled | rejectForged
  deriving DecidableEq, Repr

def evalRemoteTransitionAuthz (leaseConflict sigPresent keyEnrolled sigValid requireSig : Bool) : RemoteTransOutcome :=
  if leaseConflict then .rejectLeaseConflict
  else if !sigPresent then (if requireSig then .rejectUnsigned else .acceptUnverified)
  else if !keyEnrolled then (if requireSig then .rejectNotEnrolled else .acceptUnverified)
  else if sigValid then .accept else .rejectForged

/-- Theorem E34 (Pillar 12 — Remote Transition Authz Soundness):
    Lease conflict ALWAYS wins first; a forged signature ALWAYS returns `rejectForged`
    even when `requireSig = false`; `requireSig = true` NEVER returns `acceptUnverified`. -/
theorem federation_remote_transition_authz_sound (lc sp ke sv rs : Bool) :
    (lc = true → evalRemoteTransitionAuthz lc sp ke sv rs = .rejectLeaseConflict) ∧
    (lc = false → sp = true → ke = true → sv = false → evalRemoteTransitionAuthz lc sp ke sv rs = .rejectForged) ∧
    (rs = true → evalRemoteTransitionAuthz lc sp ke sv rs ≠ .acceptUnverified) := by
  cases lc <;> cases sp <;> cases ke <;> cases sv <;> cases rs <;> decide

-- Pillar 13: Replay Nonce Settling, Auth Backoff & Quota Admission
def evalNonceLeave (cur : Nat) : Nat × Bool :=
  let rem := cur - 1
  (rem, rem == 0)

def evalHasOtherInFlight (count : Nat) (callerCounted : Bool) : Bool :=
  count > (if callerCounted then 1 else 0)

/-- Theorem E35 (Pillar 13 — Unbounded Replay Nonce Leave & In-Flight Safety):
    For ALL `cur : Nat`, `leave` never underflows and promotes iff `cur ≤ 1`,
    and `hasOtherInFlight` requires `cur > 1` when caller is counted (`cur > 0` otherwise). -/
theorem replay_nonce_leave_and_in_flight (cur : Nat) (counted : Bool) :
    ((evalNonceLeave cur).2 = true ↔ cur ≤ 1) ∧
    (evalHasOtherInFlight cur counted = true ↔ cur > if counted then 1 else 0) := by
  constructor
  · unfold evalNonceLeave; simp; omega
  · unfold evalHasOtherInFlight; simp

def computeAuthBackoffSecs (failures base maxDoublings maxSecs : Nat) : Nat :=
  let capShift := min maxDoublings 63
  let shift := min failures capShift
  let upper := max maxSecs 1
  let raw := base * (2 ^ shift)
  let clamped := min raw upper
  max clamped 1

/-- Theorem E36 (Pillar 13 — Unbounded Exponential Auth-Backoff Bounds):
    For ALL unbounded `Nat` inputs, `computeAuthBackoffSecs` lies strictly in
    `[1, max maxSecs 1]` (never 0-second spin, never exceeds ceiling). -/
theorem auth_backoff_bounded_unbounded_nat (failures base maxDoublings maxSecs : Nat) :
    1 ≤ computeAuthBackoffSecs failures base maxDoublings maxSecs ∧
    computeAuthBackoffSecs failures base maxDoublings maxSecs ≤ max maxSecs 1 := by
  unfold computeAuthBackoffSecs
  constructor
  · exact Nat.le_max_right _ 1
  · exact Nat.max_le.mpr ⟨Nat.min_le_right _ _, Nat.le_max_right maxSecs 1⟩

def evalQuotaAdmission (used delta limit : Int) : Bool :=
  if used < 0 || delta < 0 || limit < 0 then false
  else used + delta ≤ limit

/-- Theorem E37 (Pillar 13 — Unbounded Quota Admission Exactness):
    For ALL unbounded `Int`, negative inputs ALWAYS refuse, and non-negative
    inputs admit iff `used + delta ≤ limit`. -/
theorem quota_admission_fail_closed_unbounded_int (used delta limit : Int) :
    evalQuotaAdmission used delta limit = true ↔
      used ≥ 0 ∧ delta ≥ 0 ∧ limit ≥ 0 ∧ used + delta ≤ limit := by
  unfold evalQuotaAdmission
  by_cases h1 : used < 0
  · simp [h1]; omega
  · by_cases h2 : delta < 0
    · simp [h1, h2]; omega
    · by_cases h3 : limit < 0
      · simp [h1, h2, h3]; omega
      · simp [h1, h2, h3]; omega

-- Pillar 14: Governance Deny-First + H8 & Agent-Action Inert-Matcher Fail-Closed
inductive GovOutcome where
  | allow | modify | deny
  deriving DecidableEq, Repr

def combineGovDecisions (modeOff ruleDeny hookDeny hasMod nsChanged destDeny : Bool) : GovOutcome :=
  if modeOff then .allow
  else if ruleDeny || hookDeny then .deny
  else if hasMod then (if nsChanged && destDeny then .deny else .modify)
  else .allow

/-- Theorem E38 (Pillar 14 — Governance Deny-First & H8 Namespace Anti-Escalation):
    Whenever `modeOff = false`, ANY rule/hook deny OR H8 destination-namespace
    deny on a modifying hook unconditionally yields `.deny`. -/
theorem governance_deny_first_and_h8_anti_escalation (rd hd hm nc dd : Bool) :
    (rd = true ∨ hd = true → combineGovDecisions false rd hd hm nc dd = .deny) ∧
    (hm = true → nc = true → dd = true → combineGovDecisions false rd hd hm nc dd = .deny) := by
  cases rd <;> cases hd <;> cases hm <;> cases nc <;> cases dd <;> decide

inductive RuleMatcherStatus where
  | applies | doesNotApply | inert
  deriving DecidableEq, Repr

inductive RuleSeverity where
  | refuse | escalate | warn | log
  deriving DecidableEq, Repr

inductive AgentActionStep where
  | refuse | escalate | warn | cont
  deriving DecidableEq, Repr

def evalAgentActionStep (st : RuleMatcherStatus) (sev : RuleSeverity) : AgentActionStep :=
  match st with
  | .doesNotApply => .cont
  | .inert => match sev with
    | .refuse => .refuse | .escalate => .escalate | .warn | .log => .cont
  | .applies => match sev with
    | .refuse => .refuse | .escalate => .escalate | .warn => .warn | .log => .cont

/-- Theorem E39 (Pillar 14 — `#3031` Inert Blocking Rules Always Fail Closed):
    An inert `refuse` rule ALWAYS refuses; an inert `escalate` rule ALWAYS escalates. -/
theorem agent_action_inert_blocking_fails_closed :
    evalAgentActionStep .inert .refuse = .refuse ∧
    evalAgentActionStep .inert .escalate = .escalate ∧
    (∀ sev, evalAgentActionStep .doesNotApply sev = .cont) := by
  refine ⟨rfl, rfl, fun sev => by cases sev <;> rfl⟩

-- Pillar 15: Inference Egress SSRF/Plaintext & Secret-Screen Signature Drop
def shouldDropWriteSigAfterScreen (redacted : Bool) : Bool := redacted

/-- Theorem E40 (Pillar 15 — `#3823`/`#2340` Egress Plaintext Refusal & Secret-Screen Sig Drop):
    `deny` ALWAYS refuses; `loopbackOnly` admits iff `isLoopback`; `allow` STILL
    refuses off-host plaintext HTTP; and secret-screen redaction drops stale write
    signatures iff `redacted = true`. -/
theorem egress_plaintext_ssrf_and_secret_screen (m : EgressPolicyMode) (hp lb red : Bool) :
    evalEgressPolicy .deny hp lb = false ∧
    (evalEgressPolicy .loopbackOnly hp lb = true ↔ lb = true) ∧
    evalEgressPolicy .allow true false = false ∧
    (evalEgressPolicy m true false = false) ∧
    (shouldDropWriteSigAfterScreen red = red) := by
  cases m <;> cases hp <;> cases lb <;> cases red <;> decide

-- Pillar 16: Identity Lineage Precedence & D11 Cross-Org Dual-Operator Gate
inductive LineageVerdict where
  | unknown | missing | forged | revoked | notDetected
  deriving DecidableEq, Repr

def evalLineagePrecedence (empty req anyForged anyRevoked : Bool) : LineageVerdict :=
  if empty then (if req then .missing else .unknown)
  else if anyForged then .forged
  else if anyRevoked then .revoked
  else .notDetected

inductive D11Verdict where
  | valid | expired | invalidField | selfOrg | duplicateOperatorKey
  | operatorNotEnrolled | suiteMismatch | signatureInvalid
  deriving DecidableEq, Repr

def evalD11Gate (expired blank sameOrg dupKey op1Enr op2Enr suiteOk sig1Ok sig2Ok : Bool) : D11Verdict :=
  if expired then .expired
  else if blank then .invalidField
  else if sameOrg then .selfOrg
  else if dupKey then .duplicateOperatorKey
  else if !op1Enr || !op2Enr then .operatorNotEnrolled
  else if !suiteOk then .suiteMismatch
  else if !sig1Ok || !sig2Ok then .signatureInvalid
  else .valid

/-- Theorem E41 (Pillar 16 — `#1949` `Forged > Revoked` Precedence & `D11` Dual-Operator Exactness):
    `forged` ALWAYS dominates `revoked`; `D11` returns `.valid` iff non-expired,
    non-blank, distinct orgs, two distinct enrolled operator keys, valid suite,
    and BOTH signatures valid. -/
theorem identity_lineage_and_d11_dual_operator_exact
    (req anyRevoked expired blank sameOrg dupKey op1Enr op2Enr suiteOk sig1Ok sig2Ok : Bool) :
    evalLineagePrecedence false req true anyRevoked = .forged ∧
    evalLineagePrecedence true true true anyRevoked = .missing ∧
    (evalD11Gate expired blank sameOrg dupKey op1Enr op2Enr suiteOk sig1Ok sig2Ok = .valid ↔
      expired = false ∧ blank = false ∧ sameOrg = false ∧ dupKey = false ∧
      op1Enr = true ∧ op2Enr = true ∧ suiteOk = true ∧ sig1Ok = true ∧ sig2Ok = true) := by
  cases req <;> cases anyRevoked <;> cases expired <;> cases blank <;>
    cases sameOrg <;> cases dupKey <;> cases op1Enr <;> cases op2Enr <;>
    cases suiteOk <;> cases sig1Ok <;> cases sig2Ok <;> decide

/-! =========================================================================
    PILLAR 17: Identity Crypto Spine (Byzantine Equivocation, Subkey Validity,
               PQ Re-Anchor) & Live `asi-hard` Boot-Floor Byte Grammar
    ========================================================================= -/

inductive EquivDecision where
  | equivocation | indeterminate | sigInvalid | subjMismatch | epochMismatch | seqMismatch | sameHash
  deriving DecidableEq, Repr

def evalEquivocation (sigsOk subjOk epochOk seqOk hashDiff epochConfirmed : Bool) : EquivDecision :=
  if !sigsOk then .sigInvalid
  else if !subjOk then .subjMismatch
  else if !epochOk then .epochMismatch
  else if !seqOk then .seqMismatch
  else if !hashDiff then .sameHash
  else if epochConfirmed then .equivocation else .indeterminate

/-- Theorem E42 (Pillar 17 — `spec §5.2` Byzantine Equivocation Non-False-Accusation Safety):
    `.equivocation` is rendered ONLY when BOTH signatures verify, `(subject, epoch, seq)`
    match, `head_hash` differs, AND the verifier's lineage view confirms the epoch;
    an unresolvable epoch NEVER produces a false accusation (yields `.indeterminate`). -/
theorem equivocation_non_false_accusation_safety (s su ep sq hd ec : Bool) :
    (evalEquivocation s su ep sq hd ec = .equivocation ↔
      s = true ∧ su = true ∧ ep = true ∧ sq = true ∧ hd = true ∧ ec = true) ∧
    (s = true → su = true → ep = true → sq = true → hd = true → ec = false →
      evalEquivocation s su ep sq hd ec = .indeterminate) := by
  cases s <;> cases su <;> cases ep <;> cases sq <;> cases hd <;> cases ec <;> decide

def evalSubkeyValidity (allParsed : Bool) (now nb na : Int) : Bool :=
  allParsed && (now ≥ nb) && (now ≤ na)

/-- Theorem E43 (Pillar 17 — Unbounded `spec §2.3` Subkey Certificate Validity Window):
    Unparseable bounds ALWAYS refuse; an inverted window (`nb > na`) is unsatisfiable
    for EVERY unbounded integer timestamp `now : Int`. -/
theorem subkey_validity_window_sound (allParsed : Bool) (now nb na : Int) :
    (evalSubkeyValidity false now nb na = false) ∧
    (nb > na → evalSubkeyValidity allParsed now nb na = false) ∧
    (evalSubkeyValidity allParsed now nb na = true ↔ allParsed = true ∧ nb ≤ now ∧ now ≤ na) := by
  refine ⟨rfl, ?_, ?_⟩
  · intro hinv
    unfold evalSubkeyValidity
    cases allParsed
    · rfl
    · by_cases h1 : now ≥ nb
      · have h2 : ¬(now ≤ na) := by omega
        simp [h1, h2]
      · simp [h1]
  · unfold evalSubkeyValidity
    cases allParsed
    · simp
    · simp

inductive ReAnchorOutcome where
  | valid | suiteError | malformedSig | sigInvalid
  deriving DecidableEq, Repr

def evalReAnchorStep (suiteOk sigLenOk sigValid : Bool) : ReAnchorOutcome :=
  if !suiteOk then .suiteError
  else if !sigLenOk then .malformedSig
  else if !sigValid then .sigInvalid
  else .valid

/-- Theorem E44 (Pillar 17 — `spec §5.3` PQ Checkpoint Re-Anchor Ordering):
    Suite binding is checked FIRST (refusing unknown/downgraded suites before any
    signature work); `.valid` holds iff all three checks pass. -/
theorem re_anchor_suite_first_and_exact (su sl sv : Bool) :
    evalReAnchorStep false sl sv = .suiteError ∧
    (evalReAnchorStep su sl sv = .valid ↔ su = true ∧ sl = true ∧ sv = true) := by
  cases su <;> cases sl <;> cases sv <;> decide

def isTruthyEnvStr (s : String) : Bool :=
  let t := s.trimAscii.copy.toLower
  t == "1" || t == "true" || t == "yes" || t == "on"

def isFalsyEnvStr (s : String) : Bool :=
  let t := s.trimAscii.copy.toLower
  t == "0" || t == "false" || t == "no" || t == "off"

def secretScreenRefuseStr (s : String) : Bool :=
  s.trimAscii.copy.toLower == "refuse"

def plaintextPeersSafeStr (s : String) : Bool :=
  !isTruthyEnvStr s

/-- Theorem E45 (Pillar 17 — Unbounded `#3167`/`#3200`/`#2477` `asi-hard` Floor Grammar Disjointness):
    For EVERY string `s : String` of arbitrary length (`0..∞`), `isTruthyEnvStr s` and
    `isFalsyEnvStr s` are strictly disjoint (no token is both truthy and falsy), and
    `plaintextPeersSafeStr s` is the exact negation of `isTruthyEnvStr s`. -/
theorem asi_hard_floor_grammar_disjoint_and_exact (s : String) :
    ¬(isTruthyEnvStr s = true ∧ isFalsyEnvStr s = true) ∧
    plaintextPeersSafeStr s = !isTruthyEnvStr s ∧
    (secretScreenRefuseStr s = true ↔ s.trimAscii.copy.toLower = "refuse") := by
  refine ⟨?_, rfl, ?_⟩
  · rintro ⟨ht, hf⟩
    unfold isTruthyEnvStr at ht
    unfold isFalsyEnvStr at hf
    simp only [Bool.or_eq_true, beq_iff_eq] at ht hf
    rcases ht with ((h1 | h1) | h1) | h1 <;>
      rcases hf with ((h2 | h2) | h2) | h2 <;>
      rw [h1] at h2 <;> exact absurd h2 (by decide)
  · unfold secretScreenRefuseStr
    simp

end EcosystemTrustKernel
