-- Copyright 2026 AlphaOne LLC
-- SPDX-License-Identifier: Apache-2.0
--
-- Exhaustive differential oracle for #10882 across ALL 13 proved A2A Trust
-- Kernel subsystems (177 rows) so Rust verifies 100% bit-for-bit agreement
-- with the Lean 4 model:
--   1. RESOLVE (12 exhaustive combinations)
--   2. WIRE (48 exhaustive combinations)
--   3. OUTCOME (12 exhaustive combinations)
--   4. POLICY (8 exhaustive combinations)
--   5. CANON_V1 & CANON_V2 (exact hex byte layout parity!)
--   6. TASK_STATE (all 9 states)
--   7. JWS_ALG (pinned + hostile algorithms)
--   8. SELECTIVE_CARD, SSE_FILTER, SKEW (boundary & i64-edge values)

import A2aTrustKernel

open A2aTrustKernel

def errStr : AttestError → String
  | .requiredMissing => "RequiredMissing"
  | .malformed => "Malformed"
  | .unknownKey => "UnknownKey"
  | .invalidSignature => "InvalidSignature"
  | .agentMismatch => "AgentMismatch"
  | .invalidTimestamp => "InvalidTimestamp"
  | .staleTimestamp => "StaleTimestamp"
  | .missingVerifyingKeys => "MissingVerifyingKeys"
  | .suiteDowngrade => "SuiteDowngrade"
  | .suiteMismatch => "SuiteMismatch"

def hexDigit (n : Nat) : Char :=
  match n with
  | 0 => '0' | 1 => '1' | 2 => '2' | 3 => '3'
  | 4 => '4' | 5 => '5' | 6 => '6' | 7 => '7'
  | 8 => '8' | 9 => '9' | 10 => 'a' | 11 => 'b'
  | 12 => 'c' | 13 => 'd' | 14 => 'e' | _ => 'f'

def toHex (bs : List UInt8) : String :=
  String.ofList (bs.flatMap fun b => [hexDigit (b.toNat / 16), hexDigit (b.toNat % 16)])

def taskStateStr : TaskState → String
  | .unspecified => "TASK_STATE_UNSPECIFIED"
  | .submitted => "TASK_STATE_SUBMITTED"
  | .working => "TASK_STATE_WORKING"
  | .completed => "TASK_STATE_COMPLETED"
  | .failed => "TASK_STATE_FAILED"
  | .canceled => "TASK_STATE_CANCELED"
  | .inputRequired => "TASK_STATE_INPUT_REQUIRED"
  | .rejected => "TASK_STATE_REJECTED"
  | .authRequired => "TASK_STATE_AUTH_REQUIRED"

def main : IO Unit := do
  let suites := [Suite.ed25519, Suite.hybridEd25519MlDsa87, Suite.mlDsa87]
  let bools := [false, true]

  -- 1. RESOLVE (12)
  for he in bools do
    for hp in bools do
      for ms in suites do
        let res := match resolveRequiredSuite he hp ms with
          | .ok s => s!"OK:{s.asStr}"
          | .error e => s!"ERR:{errStr e}"
        IO.println s!"RESOLVE,{he},{hp},{ms.asStr},{res}"

  -- 2. WIRE (48)
  let optSuites : List (Option Suite) := [none, some .ed25519, some .hybridEd25519MlDsa87, some .mlDsa87]
  for req in suites do
    for dec in optSuites do
      let decStr := match dec with | none => "none" | some s => s.asStr
      for hes in bools do
        for hps in bools do
          let res := match checkWireSuiteGate req dec hes hps with
            | .ok () => "OK"
            | .error e => s!"ERR:{errStr e}"
          IO.println s!"WIRE,{req.asStr},{decStr},{hes},{hps},{res}"

  -- 3. OUTCOME (12)
  for req in suites do
    for eo in bools do
      for po in bools do
        let res := match evaluateSignatureOutcomes req eo po with
          | .ok () => "OK"
          | .error e => s!"ERR:{errStr e}"
        IO.println s!"OUTCOME,{req.asStr},{eo},{po},{res}"

  -- 4. POLICY (8)
  for asi in bools do
    for xorg in bools do
      for hk in bools do
        let p := resolvePolicy asi xorg
        let boot := match validateStartupPolicy p hk with
          | .ok () => "OK"
          | .error e => s!"ERR:{errStr e}"
        IO.println s!"POLICY,{asi},{xorg},{hk},{p.required},{boot}"

  -- 5. CANON_V1 & CANON_V2 exact hex bytes (8 incl. empty-slice boundary)
  let c1 := canonicalV1 "alice".toUTF8.toList "kid-1".toUTF8.toList "2027-01-01T00:00:00Z".toUTF8.toList "hello".toUTF8.toList
  IO.println s!"CANON_V1,alice,kid-1,2027-01-01T00:00:00Z,hello,{toHex c1}"
  let c1Empty := canonicalV1 [] [] [] []
  IO.println s!"CANON_V1,,,,,{toHex c1Empty}"
  for s in suites do
    let c2 := canonicalV2 "alice".toUTF8.toList "kid-1".toUTF8.toList "2027-01-01T00:00:00Z".toUTF8.toList s.asStr.toUTF8.toList "hello".toUTF8.toList
    IO.println s!"CANON_V2,alice,kid-1,2027-01-01T00:00:00Z,{s.asStr},hello,{toHex c2}"
  let c2Empty := canonicalV2 [] [] [] "mldsa87".toUTF8.toList []
  IO.println s!"CANON_V2,,,,mldsa87,,{toHex c2Empty}"
  let bLeft := canonicalV2 "a".toUTF8.toList "bc".toUTF8.toList "t".toUTF8.toList "mldsa87".toUTF8.toList "x".toUTF8.toList
  let bRight := canonicalV2 "ab".toUTF8.toList "c".toUTF8.toList "t".toUTF8.toList "mldsa87".toUTF8.toList "x".toUTF8.toList
  IO.println s!"CANON_V2,a,bc,t,mldsa87,x,{toHex bLeft}"
  IO.println s!"CANON_V2,ab,c,t,mldsa87,x,{toHex bRight}"

  -- 6. TASK_STATE (9 — both isTerminal and isNonTerminalCas!)
  let states := [TaskState.unspecified, .submitted, .working, .completed, .failed, .canceled, .inputRequired, .rejected, .authRequired]
  for st in states do
    IO.println s!"TASK_STATE,{taskStateStr st},{st.isTerminal},{st.isNonTerminalCas}"

  -- 7. JWS_ALG (7)
  for alg in ["EdDSA", "ML-DSA-87", "none", "NONE", "HS256", "RS256", ""] do
    let res := match classifyJwsAlg alg with
      | some .edDsa => "EdDsa"
      | some .mlDsa87 => "MlDsa87"
      | none => "NONE"
    IO.println s!"JWS_ALG,{alg},{res}"

  -- 8. SELECTIVE_CARD (16)
  for re in bools do
    for rp in bools do
      for ve in [0, 1] do
        for vp in [0, 1] do
          IO.println s!"SELECTIVE,{re},{rp},{ve},{vp},{checkSelectiveCardVerified re rp ve vp}"

  -- 9. SSE_FILTER (3)
  for (init, xs) in [(0, [1, 1, 2, 0, 5, 3, 5, 6]), (10, [5, 10, 11, 11, 15]), (-5, [-6, -5, -4, 0])] do
    let out := filterSseStream init xs
    let xsStr := String.intercalate ";" (xs.map toString)
    let outStr := String.intercalate ";" (out.map toString)
    IO.println s!"SSE,{init},{xsStr},{outStr}"

  -- 10. SKEW (8 incl. i64::MIN / i64::MAX extreme boundaries)
  for (a, b) in [
    (1000, 1000), (1000, 1300), (1000, 1301), (1000, 700), (1000, 699),
    (-9223372036854775808, 0), (9223372036854775807, 9223372036854775807),
    (-9223372036854775808, 9223372036854775807)
  ] do
    IO.println s!"SKEW,{a},{b},{isTimestampWithinSkew a b}"

  -- 11. PUBLIC_URL_PORT (10) & REG_NAME (10)
  for p in ["", "0", "00", "080", "1", "80", "443", "65535", "65536", "999999"] do
    IO.println s!"PORT,{p},{validPortBytes p.toUTF8.toList}"
  for h in ["", "example.com", "a-b_c~1", "user@host", "host%20name", "host/path", "host?q", "host#f", "host\\x", "host:80"] do
    IO.println s!"REGNAME,{h},{validRegNameBytes h.toUTF8.toList}"

  -- 12. HISTORY_LENGTH (6) & VERSION (6) & HTTP_STATUS (9)
  for hl in [none, some (-2147483648), some (-1), some 0, some 1, some 2147483647] do
    let inStr := match hl with | none => "none" | some n => toString n
    let outStr := match historyLength hl with
      | .ok none => "OK:none"
      | .ok (some k) => s!"OK:{k}"
      | .error e => s!"ERR:{e}"
    IO.println s!"HISTLEN,{inStr},{outStr}"
  for v in [none, some "1.0", some " 1.0 ", some "\u00a01.0", some "", some "2.0", some "1.0.0"] do
    let inStr := match v with | none => "NONE" | some s => s
    IO.println s!"VERSION,{inStr},{checkVersion v}"
  -- Hex-encoded control/whitespace version witnesses (SP, HTAB, CR, LF, FF 0x0C, NBSP)
  for s in ["\x0c1.0", "\t1.0\r\n", "\u00a01.0", " 1.0 "] do
    IO.println s!"VERSION_HEX,{toHex s.toUTF8.toList},{checkVersion (some s)}"
  for code in [-32700, -32600, -32601, -32602, -32603, -32001, -32004, -32006, 0] do
    IO.println s!"HTTPSTAT,{code},{httpStatusFor code}"
