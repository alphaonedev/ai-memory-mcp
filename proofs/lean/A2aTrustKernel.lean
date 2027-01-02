-- Copyright 2026 AlphaOne LLC
-- SPDX-License-Identifier: Apache-2.0
--
-- #10882 — Lean 4 Machine-Checked Formal Specification & Proofs for the
-- ai-memory v1.1.0 A2A 1.0 + PQC Trust Kernel (`crates/ai-memory-a2a`).
--
-- Zero `sorry`. Zero custom `axiom`s. Zero `native_decide`. Verified 100% by
-- Lean 4's small trusted kernel (`leanprover/lean4:stable`, v4.37.1).
-- Paired with Kani Rust MIR harnesses (`crates/ai-memory-a2a/src/kani_proofs.rs`)
-- and Rust <-> Lean differential oracle verification (`DiffCheck.lean`).

namespace A2aTrustKernel

/-! ## 1. PQC Attestation Suite Authority & Anti-Downgrade (Spec §2.4) -/

inductive Suite where
  | ed25519
  | hybridEd25519MlDsa87
  | mlDsa87
  deriving DecidableEq, Repr, BEq

def Suite.securityRank : Suite → Nat
  | .ed25519 => 0
  | .hybridEd25519MlDsa87 => 1
  | .mlDsa87 => 2

def Suite.isPostQuantum : Suite → Bool
  | .ed25519 => false
  | .hybridEd25519MlDsa87 => true
  | .mlDsa87 => true

def Suite.asStr : Suite → String
  | .ed25519 => "ed25519"
  | .hybridEd25519MlDsa87 => "hybrid-ed25519-mldsa87"
  | .mlDsa87 => "mldsa87"

inductive AttestError where
  | requiredMissing
  | malformed
  | unknownKey
  | invalidSignature
  | agentMismatch
  | invalidTimestamp
  | staleTimestamp
  | missingVerifyingKeys
  | suiteDowngrade
  | suiteMismatch
  deriving DecidableEq, Repr, BEq

def resolveRequiredSuite (hasEd hasPq : Bool) (minSuite : Suite) : Except AttestError Suite :=
  if !hasEd && !hasPq then
    .error .unknownKey
  else
    match minSuite with
    | .mlDsa87 =>
      if hasPq then .ok .mlDsa87 else .error .suiteDowngrade
    | .hybridEd25519MlDsa87 =>
      match hasEd, hasPq with
      | true, true => .ok .hybridEd25519MlDsa87
      | false, true => .ok .mlDsa87
      | _, false => .error .suiteDowngrade
    | .ed25519 =>
      match hasEd, hasPq with
      | true, true => .ok .hybridEd25519MlDsa87
      | false, true => .ok .mlDsa87
      | true, false => .ok .ed25519
      | false, false => .error .unknownKey

/-- Theorem 1 (Monotonic Anti-Downgrade):
    For ALL enrolled key states and ALL deployment minimum suites, any admitted
    required suite has rank >= minSuite.securityRank, and whenever a PQC key is
    enrolled (`hasPq = true`), the required suite is ALWAYS post-quantum. -/
theorem resolveRequiredSuite_anti_downgrade
    (hasEd hasPq : Bool) (minSuite req : Suite)
    (h : resolveRequiredSuite hasEd hasPq minSuite = .ok req) :
    req.securityRank ≥ minSuite.securityRank ∧ (hasPq = true → req.isPostQuantum = true) := by
  cases hasEd <;> cases hasPq <;> cases minSuite <;> simp [resolveRequiredSuite] at h
  all_goals subst h; simp [Suite.securityRank, Suite.isPostQuantum]

/-- Theorem 2 (No Empty Key Admission):
    With neither Ed25519 nor ML-DSA-87 enrolled, key resolution ALWAYS returns `unknownKey`. -/
theorem resolveRequiredSuite_no_empty_key (minSuite : Suite) :
    resolveRequiredSuite false false minSuite = .error .unknownKey := by
  cases minSuite <;> rfl

/-- Theorem 2b (No Classical Key Under PQC Deployment):
    When deployment requires a PQC suite and no ML-DSA-87 key is enrolled (only Ed25519),
    resolution ALWAYS fails closed with `suiteDowngrade`. -/
theorem resolveRequiredSuite_pqc_min_refuses_ed_only (minSuite : Suite)
    (hPq : minSuite.isPostQuantum = true) :
    resolveRequiredSuite true false minSuite = .error .suiteDowngrade := by
  cases minSuite <;> simp [Suite.isPostQuantum, resolveRequiredSuite] at hPq ⊢

/-! ## 2. Hardened Policy & Startup Fail-Closed Guard -/

structure Policy where
  required : Bool
  crossOrgSovereign : Bool
  deriving DecidableEq, Repr

def resolvePolicy (isAsiHard crossOrg : Bool) : Policy :=
  { required := isAsiHard || crossOrg, crossOrgSovereign := crossOrg }

def validateStartupPolicy (p : Policy) (hasKeys : Bool) : Except AttestError Unit :=
  if p.required && !hasKeys then .error .missingVerifyingKeys else .ok ()

/-- Theorem 3 (Hardened & Cross-Org Fail-Closed Startup):
    `required` equals `isAsiHard || crossOrg`, and boot without keys under
    `required = true` ALWAYS returns `missingVerifyingKeys`. -/
theorem policy_resolve_and_startup_fail_closed (isAsiHard crossOrg hasKeys : Bool) :
    (resolvePolicy isAsiHard crossOrg).required = (isAsiHard || crossOrg) ∧
    (validateStartupPolicy (resolvePolicy isAsiHard crossOrg) hasKeys = .error .missingVerifyingKeys ↔
      (isAsiHard || crossOrg) = true ∧ hasKeys = false) := by
  cases isAsiHard <;> cases crossOrg <;> cases hasKeys <;>
    simp [resolvePolicy, validateStartupPolicy]

/-! ## 3. Wire Suite Never Weakens Enrolled Authority & Strict AND Hybrid -/

def checkWireSuiteGate (required : Suite) (declared : Option Suite) (hasEdSig hasPqSig : Bool) :
    Except AttestError Unit :=
  match required with
  | .ed25519 =>
    if !hasEdSig then .error .malformed
    else if hasPqSig then .error .suiteMismatch
    else match declared with
      | none | some .ed25519 => .ok ()
      | some _ => .error .suiteMismatch
  | .hybridEd25519MlDsa87 =>
    match declared with
    | none => .error .suiteDowngrade
    | some d =>
      if d.securityRank < required.securityRank then .error .suiteDowngrade
      else if d ≠ required then .error .suiteMismatch
      else if !hasEdSig then .error .malformed
      else if !hasPqSig then .error .suiteDowngrade
      else .ok ()
  | .mlDsa87 =>
    match declared with
    | none => .error .suiteDowngrade
    | some d =>
      if d.securityRank < required.securityRank then .error .suiteDowngrade
      else if !hasPqSig then .error .suiteDowngrade
      else .ok ()

/-- Theorem 4 (Wire Suite Never Weakens Enrolled Authority — Spec §2.4):
    Under any PQC required suite, omitting `declared`, declaring a lower-rank
    suite, or omitting `pq_signature_b64` ALWAYS fails closed; admission is
    possible ONLY when `declared = some required` and required signatures exist. -/
theorem wire_suite_never_weakens_authority
    (required : Suite) (declared : Option Suite) (hasEdSig hasPqSig : Bool)
    (hPq : required.isPostQuantum = true)
    (hOk : checkWireSuiteGate required declared hasEdSig hasPqSig = .ok ()) :
    declared = some required ∧ hasPqSig = true ∧
    (required = .hybridEd25519MlDsa87 → hasEdSig = true) := by
  cases required <;> cases declared with
  | none =>
    simp [Suite.isPostQuantum, checkWireSuiteGate] at hPq hOk
  | some d =>
    cases d <;> cases hasEdSig <;> cases hasPqSig <;>
      simp [Suite.isPostQuantum, Suite.securityRank, checkWireSuiteGate] at hPq hOk ⊢

def evaluateSignatureOutcomes (required : Suite) (edOk pqOk : Bool) : Except AttestError Unit :=
  match required with
  | .ed25519 => if edOk then .ok () else .error .invalidSignature
  | .hybridEd25519MlDsa87 => if edOk && pqOk then .ok () else .error .invalidSignature
  | .mlDsa87 => if pqOk then .ok () else .error .invalidSignature

/-- Theorem 5 (Strict AND Hybrid Semantics):
    Hybrid attestation succeeds iff BOTH Ed25519 AND FIPS 204 ML-DSA-87 verify. -/
theorem hybrid_strict_and_admission (edOk pqOk : Bool) :
    evaluateSignatureOutcomes .hybridEd25519MlDsa87 edOk pqOk = .ok () ↔
      (edOk = true ∧ pqOk = true) := by
  cases edOk <;> cases pqOk <;> simp [evaluateSignatureOutcomes]

/-! ## 4. Unbounded Canonical Framing Injectivity & Domain Separation -/

def u32BeBytes (n : Nat) : List UInt8 :=
  [ UInt8.ofNat ((n / 16777216) % 256),
    UInt8.ofNat ((n / 65536) % 256),
    UInt8.ofNat ((n / 256) % 256),
    UInt8.ofNat (n % 256) ]

def lpEncode (bs : List UInt8) : List UInt8 :=
  u32BeBytes bs.length ++ bs

/-- `"ai-memory-a2a-attest-v1\0"` (24 bytes, byte 22 = `0x31` `'1'`). -/
def domainV1 : List UInt8 :=
  [97, 105, 45, 109, 101, 109, 111, 114, 121, 45, 97, 50, 97, 45, 97, 116, 116, 101, 115, 116, 45, 118, 49, 0]

/-- `"ai-memory-a2a-attest-v2\0"` (24 bytes, byte 22 = `0x32` `'2'`). -/
def domainV2 : List UInt8 :=
  [97, 105, 45, 109, 101, 109, 111, 114, 121, 45, 97, 50, 97, 45, 97, 116, 116, 101, 115, 116, 45, 118, 50, 0]

def canonicalV1 (agent kid ts payload : List UInt8) : List UInt8 :=
  domainV1 ++ lpEncode agent ++ lpEncode kid ++ lpEncode ts ++ lpEncode payload

def canonicalV2 (agent kid ts suite payload : List UInt8) : List UInt8 :=
  domainV2 ++ lpEncode agent ++ lpEncode kid ++ lpEncode ts ++ lpEncode suite ++ lpEncode payload

/-- Theorem 6 (Unbounded Cross-Version Domain Separation):
    For ALL arbitrary-length byte sequences, `canonicalV1` and `canonicalV2`
    can NEVER collide (byte 22 is `'1'` in `domainV1` vs `'2'` in `domainV2`). -/
theorem canonical_v1_v2_domain_separation
    (a1 k1 t1 p1 a2 k2 t2 s2 p2 : List UInt8) :
    canonicalV1 a1 k1 t1 p1 ≠ canonicalV2 a2 k2 t2 s2 p2 := by
  intro h
  have h22 := congrArg (fun xs => xs[22]?) h
  simp [canonicalV1, canonicalV2, domainV1, domainV2, List.append_assoc] at h22

private theorem u32BeBytes_inj (m n : Nat) (hm : m < 2^32) (hn : n < 2^32)
    (h : u32BeBytes m = u32BeBytes n) : m = n := by
  simp only [u32BeBytes, List.cons.injEq, and_true] at h
  obtain ⟨h3, h2, h1, h0⟩ := h
  have e3 : (m / 16777216) % 256 = (n / 16777216) % 256 := by
    have := congrArg UInt8.toNat h3; simpa [UInt8.toNat_ofNat] using this
  have e2 : (m / 65536) % 256 = (n / 65536) % 256 := by
    have := congrArg UInt8.toNat h2; simpa [UInt8.toNat_ofNat] using this
  have e1 : (m / 256) % 256 = (n / 256) % 256 := by
    have := congrArg UInt8.toNat h1; simpa [UInt8.toNat_ofNat] using this
  have e0 : m % 256 = n % 256 := by
    have := congrArg UInt8.toNat h0; simpa [UInt8.toNat_ofNat] using this
  omega

private theorem lpEncode_prefix_inj (x y rx ry : List UInt8)
    (hx : x.length < 2^32) (hy : y.length < 2^32)
    (h : lpEncode x ++ rx = lpEncode y ++ ry) :
    x = y ∧ rx = ry := by
  unfold lpEncode at h
  rw [List.append_assoc, List.append_assoc] at h
  have hTake4 := congrArg (List.take 4) h
  have hu : u32BeBytes x.length = u32BeBytes y.length := by
    simpa [u32BeBytes] using hTake4
  have hLen : x.length = y.length := u32BeBytes_inj x.length y.length hx hy hu
  have hDrop4 := congrArg (List.drop 4) h
  have hRest : x ++ rx = y ++ ry := by
    simpa [u32BeBytes] using hDrop4
  exact List.append_inj hRest hLen

/-- Theorem 7 (Unbounded Length-Prefixed Framing Injectivity):
    For ALL arbitrary byte sequences of length < 2^32, `canonicalV2` is strictly
    injective: equal signed bytes imply every single field is byte-identical. -/
theorem canonical_v2_injective
    (a1 k1 t1 s1 p1 a2 k2 t2 s2 p2 : List UInt8)
    (ha1 : a1.length < 2^32) (hk1 : k1.length < 2^32) (ht1 : t1.length < 2^32)
    (hs1 : s1.length < 2^32) (hp1 : p1.length < 2^32)
    (ha2 : a2.length < 2^32) (hk2 : k2.length < 2^32) (ht2 : t2.length < 2^32)
    (hs2 : s2.length < 2^32) (hp2 : p2.length < 2^32)
    (h : canonicalV2 a1 k1 t1 s1 p1 = canonicalV2 a2 k2 t2 s2 p2) :
    a1 = a2 ∧ k1 = k2 ∧ t1 = t2 ∧ s1 = s2 ∧ p1 = p2 := by
  unfold canonicalV2 at h
  simp only [List.append_assoc] at h
  have h1 := List.append_cancel_left h
  obtain ⟨ea, h2⟩ := lpEncode_prefix_inj a1 a2 _ _ ha1 ha2 h1
  obtain ⟨ek, h3⟩ := lpEncode_prefix_inj k1 k2 _ _ hk1 hk2 h2
  obtain ⟨et, h4⟩ := lpEncode_prefix_inj t1 t2 _ _ ht1 ht2 h3
  obtain ⟨es, h5⟩ := lpEncode_prefix_inj s1 s2 _ _ hs1 hs2 h4
  have h5' : lpEncode p1 ++ [] = lpEncode p2 ++ [] := by simpa using h5
  obtain ⟨ep, _⟩ := lpEncode_prefix_inj p1 p2 [] [] hp1 hp2 h5'
  exact ⟨ea, ek, et, es, ep⟩

/-! ## 5. A2A Task State-Machine Terminal-Absorbing Safety -/

inductive TaskState where
  | unspecified
  | submitted
  | working
  | completed
  | failed
  | canceled
  | inputRequired
  | rejected
  | authRequired
  deriving DecidableEq, Repr, BEq

def TaskState.isTerminal : TaskState → Bool
  | .completed | .failed | .canceled | .rejected => true
  | _ => false

def TaskState.isNonTerminalCas : TaskState → Bool
  | .submitted | .working => true
  | _ => false

def canCasTransition (fromState toState : TaskState) : Bool :=
  fromState.isNonTerminalCas &&
  match toState with
  | .submitted | .working | .completed | .failed | .canceled => true
  | _ => false

/-- Theorem 8 (Terminal / Non-Terminal Disjointness):
    No task state can simultaneously be terminal and non-terminal CAS-eligible. -/
theorem task_state_terminal_disjoint (s : TaskState) :
    !(s.isTerminal && s.isNonTerminalCas) = true := by
  cases s <;> rfl

/-- Theorem 9 (Terminal Absorbing Safety):
    Once a task enters a terminal state, NO CAS transition can ever leave it. -/
theorem task_state_terminal_absorbing (fromState toState : TaskState)
    (hTerm : fromState.isTerminal = true) :
    canCasTransition fromState toState = false := by
  cases fromState <;> cases toState <;>
    simp [TaskState.isTerminal, TaskState.isNonTerminalCas, canCasTransition] at hTerm ⊢

/-! ## 6. Public Agent Card JWS Algorithm Pinning & Selective Verification -/

inductive JwsAlg where
  | edDsa
  | mlDsa87
  deriving DecidableEq, Repr, BEq

def classifyJwsAlg (raw : String) : Option JwsAlg :=
  if raw = "EdDSA" then some .edDsa
  else if raw = "ML-DSA-87" then some .mlDsa87
  else none

/-- Theorem 10 (Strict JWS Algorithm Pinning):
    `classifyJwsAlg` accepts ONLY `"EdDSA"` and `"ML-DSA-87"`; `"none"` and
    every other string are rejected fail-closed. -/
theorem jws_alg_pinning_fail_closed (raw : String) (a : JwsAlg)
    (h : classifyJwsAlg raw = some a) :
    (raw = "EdDSA" ∧ a = .edDsa) ∨ (raw = "ML-DSA-87" ∧ a = .mlDsa87) := by
  unfold classifyJwsAlg at h
  by_cases h1 : raw = "EdDSA"
  · simp [h1] at h
    exact Or.inl ⟨h1, h.symm⟩
  · simp [h1] at h
    by_cases h2 : raw = "ML-DSA-87"
    · simp [h2] at h
      exact Or.inr ⟨h2, h.symm⟩
    · simp [h2] at h

theorem jws_alg_none_rejected : classifyJwsAlg "none" = none := by rfl

def checkSelectiveCardVerified (requireEd requirePq : Bool) (verifiedEd verifiedPq : Nat) : Bool :=
  (requireEd || requirePq) && (!requireEd || verifiedEd ≥ 1) && (!requirePq || verifiedPq ≥ 1)

/-- Theorem 11 (Selective PQC Card Pin Soundness — Fail-Closed on `(false, false)`):
    Selective verification succeeds iff at least one algorithm is required AND
    every required algorithm verified at least once. -/
theorem jws_selective_pin_soundness (requireEd requirePq : Bool) (vEd vPq : Nat) :
    checkSelectiveCardVerified requireEd requirePq vEd vPq = true ↔
      (requireEd = true ∨ requirePq = true) ∧
      (requireEd = true → vEd ≥ 1) ∧ (requirePq = true → vPq ≥ 1) := by
  cases requireEd <;> cases requirePq <;> simp [checkSelectiveCardVerified]

/-! ## 7. SSE Monotonic Cursor & Overflow-Free Timestamp Skew Window -/

def filterSseStream : Int → List Int → List Int
  | _, [] => []
  | lastSeq, s :: rest =>
    if s > lastSeq then
      s :: filterSseStream s rest
    else
      filterSseStream lastSeq rest

private theorem filterSseStream_all_gt (lastSeq : Int) (xs : List Int) :
    ∀ y ∈ filterSseStream lastSeq xs, y > lastSeq := by
  induction xs generalizing lastSeq with
  | nil =>
    intro y hy
    simp [filterSseStream] at hy
  | cons x rest ih =>
    intro y hy
    unfold filterSseStream at hy
    split at hy
    · rename_i hgt
      simp at hy
      cases hy with
      | inl heq => subst heq; exact hgt
      | inr hmem =>
        have hgt2 := ih x y hmem
        omega
    · exact ih lastSeq y hy

/-- Theorem 12 (Unbounded SSE Strict Monotonicity & Zero Duplicates):
    For ANY finite stream of arbitrary `Int` sequence numbers, `filterSseStream`
    produces a strictly increasing sequence (`List.Pairwise (· < ·)`) — hence
    zero duplicates and zero cursor regressions. -/
theorem sse_cursor_strictly_monotonic_no_duplicates (init : Int) (xs : List Int) :
    List.Pairwise (· < ·) (filterSseStream init xs) := by
  induction xs generalizing init with
  | nil => simp [filterSseStream]
  | cons x rest ih =>
    unfold filterSseStream
    split
    · refine List.Pairwise.cons ?_ (ih x)
      intro y hy
      have hgt := filterSseStream_all_gt x rest y hy
      omega
    · exact ih init

def maxSkewSecs : Nat := 300

def isTimestampWithinSkew (nowSecs envSecs : Int) : Bool :=
  (nowSecs - envSecs).natAbs ≤ maxSkewSecs

/-- Theorem 12b (Unbounded `Int` Timestamp Skew Symmetry):
    `isTimestampWithinSkew` is symmetric across all unbounded `Int` (bounded
    Rust `i64` overflow-freedom is proved separately by Kani `kani_t12`). -/
theorem timestamp_skew_symmetric (nowSecs envSecs : Int) :
    isTimestampWithinSkew nowSecs envSecs = isTimestampWithinSkew envSecs nowSecs := by
  simp only [isTimestampWithinSkew]
  have h : (nowSecs - envSecs).natAbs = (envSecs - nowSecs).natAbs := by
    have : envSecs - nowSecs = -(nowSecs - envSecs) := by omega
    rw [this, Int.natAbs_neg]
  rw [h]

/-! ## 9. Public URL Authority Safety, `historyLength`, Version Pinning & HTTP Status Table -/

def isAsciiDigit (b : UInt8) : Bool :=
  0x30 ≤ b.toNat ∧ b.toNat ≤ 0x39

def isUnreserved (b : UInt8) : Bool :=
  let n := b.toNat
  (0x41 ≤ n ∧ n ≤ 0x5A) ∨ (0x61 ≤ n ∧ n ≤ 0x7A) ∨ (0x30 ≤ n ∧ n ≤ 0x39)
    ∨ n = 0x2D ∨ n = 0x2E ∨ n = 0x5F ∨ n = 0x7E

def isSubDelim (b : UInt8) : Bool :=
  let n := b.toNat
  n = 0x21 ∨ n = 0x24 ∨ n = 0x26 ∨ n = 0x27 ∨ n = 0x28 ∨ n = 0x29
    ∨ n = 0x2A ∨ n = 0x2B ∨ n = 0x2C ∨ n = 0x3B ∨ n = 0x3D

def validRegNameBytes (bs : List UInt8) : Bool :=
  !bs.isEmpty && bs.all (fun b => isUnreserved b || isSubDelim b)

def parsePortAcc : List UInt8 → Nat → Nat
  | [], acc => acc
  | b :: rest, acc => parsePortAcc rest (acc * 10 + (b.toNat - 0x30))

def validPortBytes (bs : List UInt8) : Bool :=
  match bs with
  | [] => false
  | b0 :: rest =>
    if bs.length > 5 then false
    else if bs.length > 1 && b0 == 0x30 then false
    else if !(bs.all isAsciiDigit) then false
    else
      let v := parsePortAcc (b0 :: rest) 0
      1 ≤ v ∧ v ≤ 65535

/-- Theorem 13a (Unbounded RFC 3986 `reg-name` Hostile-Byte Rejection):
    For ANY byte list of arbitrary length (`0..∞`), `validRegNameBytes bs = true`
    implies `bs` is non-empty and contains NONE of `'%'` (`0x25`), `'@'` (`0x40`),
    `'/'` (`0x2F`), `'?'` (`0x3F`), `'#'` (`0x23`), `'\\'` (`0x5C`), control bytes
    (`≤ 0x20` or `0x7F`), or non-ASCII bytes (`≥ 0x80`). -/
theorem validRegName_rejects_hostile_bytes (bs : List UInt8)
    (h : validRegNameBytes bs = true) :
    bs ≠ [] ∧ ∀ b ∈ bs,
      b.toNat > 0x20 ∧ b.toNat < 0x7F ∧
      b ≠ 0x25 ∧ b ≠ 0x40 ∧ b ≠ 0x2F ∧ b ≠ 0x3F ∧ b ≠ 0x23 ∧ b ≠ 0x5C := by
  unfold validRegNameBytes at h
  simp only [Bool.and_eq_true, Bool.not_eq_true', List.isEmpty_eq_false_iff,
    List.all_eq_true] at h
  refine ⟨h.1, ?_⟩
  intro b hb
  have hmem := h.2 b hb
  simp only [Bool.or_eq_true, isUnreserved, isSubDelim, decide_eq_true_eq] at hmem
  refine ⟨by omega, by omega,
    fun hbad => by subst hbad; simp at hmem,
    fun hbad => by subst hbad; simp at hmem,
    fun hbad => by subst hbad; simp at hmem,
    fun hbad => by subst hbad; simp at hmem,
    fun hbad => by subst hbad; simp at hmem,
    fun hbad => by subst hbad; simp at hmem⟩

/-- Theorem 13b (Canonical Port Bounds & ASCII-Digit Soundness):
    Any accepted port byte list is 1..5 ASCII digits with no leading zero
    and represents a port in `1..=65535`. -/
theorem validPort_sound (bs : List UInt8) (h : validPortBytes bs = true) :
    1 ≤ bs.length ∧ bs.length ≤ 5 ∧
    (∀ b ∈ bs, isAsciiDigit b = true) ∧
    (∃ b0 rest, bs = b0 :: rest ∧ b0 ≠ 0x30 ∧
      1 ≤ parsePortAcc bs 0 ∧ parsePortAcc bs 0 ≤ 65535) := by
  cases bs with
  | nil => simp [validPortBytes] at h
  | cons b0 rest =>
    simp [validPortBytes] at h
    rcases h with ⟨hlen, hlead, hdig, hge, hle⟩
    have hb0 : b0 ≠ 0x30 := by
      intro heq
      subst heq
      rcases hlead with rfl | hne
      · simp [parsePortAcc] at hge
      · exact hne rfl
    have hall : ∀ b ∈ (b0 :: rest), isAsciiDigit b = true := by
      intro b hb
      rcases List.mem_cons.mp hb with rfl | hmem
      · exact hdig.1
      · exact hdig.2 b hmem
    exact ⟨by simp, by simp; omega, hall, ⟨b0, rest, rfl, hb0, hge, hle⟩⟩

def historyLength (raw : Option Int) : Except Int (Option Nat) :=
  match raw with
  | none => .ok none
  | some n =>
    if n < 0 then .error (-32602)
    else .ok (some n.toNat)

/-- Theorem 14 (Unbounded `historyLength` Non-Negative Exactness):
    For every integer `n : Int`, `historyLength (some n)` fails with `-32602`
    iff `n < 0` and succeeds with exact value `n` iff `n ≥ 0`. -/
theorem historyLength_non_negative_exact (n : Int) :
    (n < 0 → historyLength (some n) = .error (-32602)) ∧
    (n ≥ 0 → ∃ k : Nat, historyLength (some n) = .ok (some k) ∧ (k : Int) = n) := by
  constructor
  · intro hlt; simp [historyLength, hlt]
  · intro hge
    have hnot : ¬(n < 0) := by omega
    refine ⟨n.toNat, ?_, by omega⟩
    simp [historyLength, hnot]

def checkVersion (header : Option String) : Bool :=
  match header with
  | none => true
  | some s => s.trimAscii.toString == "1.0"

/-- Theorem 15 (Unbounded `A2A-Version` Pinning):
    Absent header is accepted (`true`); any present header of arbitrary length
    is accepted iff its trimmed text is exactly `"1.0"`. -/
theorem checkVersion_pinning_exact (s : String) :
    checkVersion none = true ∧
    (checkVersion (some s) = true ↔ s.trimAscii.toString = "1.0") := by
  simp [checkVersion]

def httpStatusFor (code : Int) : Nat :=
  if code == -32700 || code == -32600 then 200
  else if code == -32001 || code == -32601 then 404
  else if code == -32603 || code == -32006 then 500
  else 400

/-- Theorem 16 (Closed HTTP Status Range & Exact Spec Code Pinning Across All `Int`):
    For EVERY integer error code `c : Int`, `httpStatusFor c` is strictly in
    `{200, 400, 404, 500}` AND pins every A2A/JSON-RPC spec code exactly. -/
theorem httpStatusFor_closed_range (c : Int) :
    (httpStatusFor c = 200 ∨ httpStatusFor c = 400 ∨
     httpStatusFor c = 404 ∨ httpStatusFor c = 500) ∧
    httpStatusFor (-32700) = 200 ∧ httpStatusFor (-32600) = 200 ∧
    httpStatusFor (-32001) = 404 ∧ httpStatusFor (-32601) = 404 ∧
    httpStatusFor (-32603) = 500 ∧ httpStatusFor (-32006) = 500 ∧
    httpStatusFor (-32602) = 400 ∧ httpStatusFor (-32009) = 400 := by
  refine ⟨?_, by decide, by decide, by decide, by decide, by decide, by decide, by decide, by decide⟩
  unfold httpStatusFor
  by_cases h1 : (c == -32700 || c == -32600) = true
  · simp [h1]
  · by_cases h2 : (c == -32001 || c == -32601) = true
    · simp [h1, h2]
    · by_cases h3 : (c == -32603 || c == -32006) = true
      · simp [h1, h2, h3]
      · simp [h1, h2, h3]

end A2aTrustKernel
