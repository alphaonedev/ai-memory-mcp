<!-- Copyright 2026 AlphaOne LLC / SPDX-License-Identifier: Apache-2.0 -->

# ai-memory v1.0.0 — Enterprise-Federation Certification (canonical trust boundary)

> **§5.4(1) canonical status.** This document is the **single canonical
> trust-boundary statement** for the ai-memory v1.0.0 enterprise-federation
> certified configuration. **Where any other document conflicts with this
> one on the trust boundary, this document supersedes it** — including
> `docs/enterprise-deployment.md`, `docs/encryption.html`,
> `docs/compliance/honest-limitations.md`, and the GitHub Pages material.
> The 2026-08-01 cutline ruling
> (`docs/audit/3x7-v1-cutline-ruling-2026-08-01.md`) is the standard this
> certification answers to; this document is the evidence-bound answer.

**Binds to:** `246fec10efa98ecbf7564f24898e310aedb015bc` (2026-12-08 §7 re-issue at the v1.0.0 GA `#10691` zero-touch catch-up fix tip; §5.4(2)–(5) re-run at this exact SHA per §7 — posture legs 25/25 PASS exits 2/2/1/0, acceptance battery 196/196 + sal-postgres 65/65 PASS, removal proof 15/15 PROVEN, bootstrap-cert-gate PASS against live PG 19.0; evidence in `docs/compliance/evidence/cert-246fec10e/`). Prior bind `645b67a631ebe325654c6c90613477cfeedd5e1b` (2026-12-07 §7 re-issue at the v1.0.0 GA Boid-epic tip; §5.4(2)–(5) re-run at this exact SHA per §7 — posture legs 25/25 PASS exits 2/2/1/0, acceptance battery 196/196 + sal-postgres 65/65 PASS, removal proof 15/15 PROVEN, bootstrap-cert-gate PASS against live PG 19.0; evidence in `docs/compliance/evidence/cert-645b67a63/`). Prior bind `529425785df3049a2a47a37c4aee9acf66362d6e` (2026-12-05 §7 re-issue at the v1.0.0 GA tip; evidence in `docs/compliance/evidence/cert-529425785/`). Prior bind `eb6efd9f9da7b5da1bb44dc79e5828b6b64f001c` (2026-12-04 §7 re-issue at the v1.0.0 GA code-freeze tip; evidence in `docs/compliance/evidence/cert-eb6efd9f9/`). Prior bind `385da3a054c4f82bcdfd51ec2d8f07ca4947f9a5` (the re-assembled batch-6 tip;
re-issued 2026-10-02 after **3 §7-watched federation-wire files changed** since the prior bind
`eba96b307` — 74 changed lines, **49 of them code**, from five commits — §5.4(2)–(5) re-run at the
new SHA per §7). The 2026-09-26 re-issue at `eba96b307`, the 2026-09-23 re-issue at `eae99be43`, the 2026-09-22 re-issue at `92209ad91`, the 2026-09-21 re-issue at `f32c18dad`, the 2026-09-12 #3607 re-bind at `ab6f2175`, the 2026-09-11
re-issue at `b0483115`, the 2026-09-11 #3595 re-issue at `ad60bead` and the original 2026-08-12
mint `e22bc93c` remain as historical records. Any change to the federation wire path or the `AI_MEMORY_FED_*` surface **voids this
certification and triggers re-cert** (see §7).

## STATUS — **VOID as of 2026-12-12** (§7 voiding triggered by `#8261` federation visibility hardening touching `src/federation/peer_attestation.rs` and `AI_MEMORY_FED_SYNC_TRUST_PEER`; prior LIVE bind `246fec10efa98ecbf7564f24898e310aedb015bc` in `docs/compliance/evidence/cert-246fec10e/` remains historical until Patch 1 §5.4(2)–(5) re-issue)

> **Amendment (2026-10-07, #6063 WP-B1 — §7 EXPIRY RECORD, certification EXPIRED).**
> The federation certification **expired** per §7 when four §7-watched
> federation-wire files changed after the bind `385da3a05`
> (`src/federation/mod.rs`, `src/federation/ns_meta_ancestor_gate.rs`,
> `src/handlers/federation_receive.rs`, `src/handlers/federation_signing_check.rs`;
> +620/−35 lines, 484 code lines, from #4447, #4478, #4495, #4499, #4356 et al.).
> The `AI_MEMORY_FED_*` identifier NAME set is unchanged. **No live claim is made
> for the post-`385da3a05` wire path.** The `385da3a05` evidence under
> `docs/compliance/evidence/cert-385da3a05/` remains a historical record of that
> bind only. This amendment does **not** re-measure anything and does **not**
> re-bind: the §5.4(2)–(5) re-measurement (posture legs, acceptance battery,
> removal proof) at the post-freeze SHA, and the re-issue to `LIVE`, are work
> package WP-B1 ([#6063](https://github.com/alphaonedev/ai-memory-mcp/issues/6063)),
> run after code freeze. Re-binding to a newer SHA without that re-measurement is
> forbidden (#3899).
>
> **Amendment (2026-10-08, #6116 - second §7 record for the #4507 doc-comment retargets).**
> Two §7-watched federation-wire files changed again after the 2026-10-07
> expiry record above, through the #4507 citation-retarget chain
> (`6c6634d66`, `015b44777`, `2a18bffe2`, merged at `cd3cb6140`):
> `src/federation/mod.rs` and `src/handlers/federation_receive.rs`, +1/-1
> lines each. Both edits are Rust doc-comment path retargets only; no code,
> no `AI_MEMORY_FED_*` identifier and no wire behaviour changed. This record
> does **not** re-measure anything and does **not** re-bind. The certification
> stays EXPIRED, and the re-measurement and re-issue stay under WP-B1
> ([#6063](https://github.com/alphaonedev/ai-memory-mcp/issues/6063)); re-binding
> without that re-measurement is forbidden (#3899).
>
> Re-validated and re-bound against `f32c18dadf8a659567960747cc2802186bac9de9`
> at the v1.0.0 promotion tip on 2026-09-21: §5.4(2) posture legs re-measured at 22 checks
> (release builds of this SHA; exits **2 / 2 / 1 / 0**; certified sqlcipher + encrypt-at-rest +
> boot-gate config **22 PASS / 0 FAIL**), the §5.4(4)/(7) acceptance battery re-run (eight named
> integration binaries + three lib-slice invocations, all green, zero failures — the lib slice
> as THREE separate invocations, not one, so no vacuous aggregate hides a leg), and the §5.4(5)
> removal proof re-run (15 controls, each broken→RED / restored→GREEN, `overall: PASS`).
> §5.4(3) Postgres+AGE and the live-pg §5.4(4) lanes executed GREEN in CI on this exact tip
> (`Certified pg+AGE cells` run 35544846676; `Check (linux-fed/macos-fed,enterprise-fed)` run
> 35544846618). Evidence in `docs/compliance/evidence/cert-f32c18dad/` and the new §7 record.
> The 2026-09-12 #3607 bind at `ab6f2175` is superseded and kept in §7);
> the earlier same-day re-issue by [#3595](https://github.com/alphaonedev/ai-memory-mcp/issues/3595)
> at `ad60bead` is superseded and kept as history in §7.
> [#3582](https://github.com/alphaonedev/ai-memory-mcp/issues/3582) changed
> the federation wire contract (absent allowlist ⇒ inbound namespace
> writes and catchup pulls refused by default) and **voided** the prior
> certification; this document is the re-issue. The #3502 VOID record and
> the 2026-08-12 mint at `e22bc93c` stay in §7/§8 as history.
>
> **Operator upgrade note.** Set `AI_MEMORY_FED_PEER_ATTESTATION` (a
> per-peer `allowed_namespaces` map) **before** deploying this SHA on a
> federated node. Without that map, inbound namespace writes and catchup
> pulls are refused by default. A valid `{}` permits boot while denying
> all peers. Standard-only escape hatch:
> `AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE=0` (legacy replication);
> `asi-hard` refuses that override. See the #3595 record at the end of §7
> for the evidence table and the behaviour-change paragraph.

> **Landing-SHA note (why the binding SHA and the SHA you are reading
> first differ).** The certification is bound to `e22bc93c`, but the
> original artifacts — this document, the removal-proof harness, and the
> `enterprise-deployment.md` supersession note — could not exist at
> `e22bc93c`, because they are what got committed *on top of* it. They
> land at **`580d8427`** (PR #2910 squash-merge), whose **sole parent is
> `e22bc93c`**. The delta between the two is **exactly three files, all
> documentation or harness, additions only**:

```
$ git diff --stat e22bc93c 580d8427
 .../ENTERPRISE-FEDERATION-CERTIFICATION.md         | 218 +++++++++++++++++++++
 docs/enterprise-deployment.md                      |  14 ++
 scripts/check-cert-removal-proof.sh                | 143 ++++++++++++++
 3 files changed, 375 insertions(+)
```

> **Zero changes under `src/`, `.github/workflows/`, or any
> `AI_MEMORY_FED_*` identifier**, so the §7 re-cert trigger is **not**
> tripped by landing the certification: the certified binary at
> `580d8427` is the same binary as at `e22bc93c`. Independently
> checkable: `b80e7fff` (the §5.3 CI head cited in §3) has a
> **byte-identical tree** to `e22bc93c`
> (`e22bc93c^{tree}` = `b80e7fff^{tree}` =
> `42db0696bb13ea524b5da9548d562b05df8ddc74`;
> `git diff --stat e22bc93c b80e7fff` is empty). This re-issue adds the
> committed evidence bundle under `docs/compliance/evidence/cert-54/`
> and this document's own ratification / caveat corrections.
>
> **Re-issue (2026-10-02, batch 6 @ `385da3a05`).** The §7 re-cert trigger
> FIRED: three watched federation-wire paths changed between `eba96b307` and
> `385da3a05` — `src/handlers/federation_receive.rs` (+33/−2),
> `src/handlers/federation_signing_check.rs` (+36/−1) and
> `src/federation/sync.rs` (+1/−1) — from FIVE commits: `ba30231af`
> (`fix(#4023)`: re-authorize peer namespace scope inside the federation
> merge transaction), `249a48601` (`fix(#4408)`: skip federated signals with
> an invalid recipient on both backends), `5881cfe19` (`fix(#4400)`: the
> postgres `/sync/push` chokepoint consults the audit-trail latch),
> `88c3201d7` (`fix(#4464,#4465)`: the audit-trail latch never erases a
> concurrent failure) and `0a9d83760` (`fix(governance)` #4300/#4414/#4415:
> host canonicaliser). **The diff is 74 lines, 49 of them code** (measured
> with `git diff -U0`, comment / blank lines stripped). The `AI_MEMORY_FED_*`
> identifier set is IDENTICAL across the range (30 = 30). Discharged by full
> re-issue.
>
> §5.4(2)–(5) were **re-run at `385da3a05`**, not carried forward: the range
> `eba96b307..385da3a05` is 360 commits (280 non-merge) — the promotion-4 →
> release landings and the batch-6 assembly (#4338, #4443, #4341, #4462,
> #4463, the diagram-twin trio, #4300, #4023, #4400 v4 `c0040eceb`, #4408,
> #4333 v2 `26d8d9015`) — all on the binary the legs certify. The batch was
> re-assembled from the first assembly `4d301e051` after its gate found two
> reds (#4400's MCP record-stop fence rendered database text; the bootstrap
> cert gate built a binary without `sal-postgres`); this record was re-run
> on the re-assembled tree rather than carried from `4d301e051`, whose
> watched federation-wire tree is byte-identical. Every figure below was measured on this SHA.
>
> **§5.4(2) posture legs** (evidence: `docs/compliance/evidence/cert-385da3a05/`;
> reproducible with `cert-385da3a05/recapture-posture.sh`, a copy of the #3607
> recapture script retargeted to this bundle, whose header declares the 22
> checks): leg 1 bare — exit **2**, 12 PASS / 10 FAIL; leg 2 hardened, gate
> unarmed — exit **2**, 20 / 2; leg 3 hardened, gate ARMED — exit **1**,
> refuses boot; leg 4 certified configuration (sqlcipher build,
> `ENCRYPT_AT_REST=1`, gate ARMED, `AI_MEMORY_DB_SYNCHRONOUS=FULL`, operator
> key pair) — exit **0**, **22 PASS / 0 FAIL**. The four exit statuses are
> recorded in `cert-385da3a05/posture-legs-exit-codes.txt`; the bare and
> hardened legs fail exactly the same checks as at `eba96b307`.
>
> **§5.4(4)/(7) acceptance battery** — 11 invocations, default features, one
> filter each; **11/11 green, zero failures**:
> `boot_fail_closed_config_3166` 15 · `doctor_posture_exit_code_3003` 2 ·
> `doctor_synchronous_posture_3553` 3 · `federation_catchup_posture_3582` 1 ·
> `federation_namespace_gate_3582` 3 · `federation_peer_posture_3582` 10 ·
> `federation_write_ns_scope_2447` 6 · `posture_control15_pg_resolution_3106` **3** ·
> `--lib enterprise_federation_posture` **37** · `--lib federation::peer_posture` 5 ·
> `--lib cli::backup::tests` 81. The lib slice was run as THREE separate
> invocations. The two lower counts (4 → 3, 39 → 37) are #4434 (`7dc81b48a`,
> `e7ddb40ea`): a build without `sal-postgres` cannot prove the driver's
> `sslmode` pin, so pg control #15 must FAIL there and the cells asserting the
> pg PASS are now gated on `sal-postgres` (a default build runs the
> fail-closed twin `pg_control_15_never_passes_without_sal_postgres_4434`).
> Because the default battery no longer reaches those cells, they were run in
> a **`--features sal-postgres` coverage leg**: `posture_control15_pg_resolution_3106`
> **4** (incl. `certified_pg_config_reaches_all_pass`) and
> `--lib enterprise_federation_posture` **39**, both green, 0 failed. Exact
> `test result:` lines in `cert-385da3a05/test-results.txt`.
>
> **§5.4(5) removal proof** — `scripts/check-cert-removal-proof.sh`, all 15
> controls, no flags, umask 022, run bare (holding one deputy build-slot
> lock): **`overall: PASS`, 15 `[PROVEN]` (`broken→RED (rc=101),
> restored→GREEN (rc=0)` each), 0 `[CERT-RED]`**, rc 0; the tracked tree was
> byte-identical after the run. Full log `cert-385da3a05/removal-proof-full.log`.
> This standalone run is the §7 artifact. The batch-6 landing gate also ran
> the removal proof in-gate on the same tip (`check-cert-removal-proof.sh`
> EXIT 0), a second, independent run by the merger.
>
> **Bootstrap cert gate** — `scripts/check-bootstrap-cert-gate.sh` (the
> two-shape gate from #4333 v2) on its SELF-BUILD path, both binaries built by
> the gate itself: leg A-pg (`sal,sal-postgres`) 5/5 `[PASS]`, leg
> A-driverless 1/1 `[PASS]` (the certified pg config is REFUSED with the sole
> fail-row `AI_MEMORY_PG_AT_REST_ATTESTED`), leg B 8/8 `[PASS]`;
> `CERT-BOOTSTRAP GATE: PASS`, rc 0. Output in
> `cert-385da3a05/bootstrap-cert-gate.log`.
>
> **§5.4(3)** pg+AGE and the self-hosted federation lanes are cited from CI;
> at the time of writing NO CI run exists on `385da3a05` (the re-assembled
> batch-6 tip has no PR), so the run ids are **not
> yet recorded here** and this leg is **pending** until CI on the merged
> batch-6 tail reports. The earlier `eba96b307` runs are NOT carried forward
> as if they covered this SHA.
>
> Labour split, recorded: f2h (ai:rehearsal-f2h) RAN every leg, WROTE this
> record and generated `MANIFEST.sha256` LAST; f2r is asked to VERIFY every
> number against the committed evidence (author ≠ reviewer) — until that is
> recorded here the re-issue is author-attested only.
>
> **Re-issue (2026-09-26, promotion 4 @ `eba96b307`).** The §7 re-cert trigger
> FIRED: two watched federation-wire paths changed between `eae99be43` and
> `eba96b307` — `src/handlers/federation_receive.rs` (+121/−18) and
> `src/handlers/federation_signing_check.rs` (+35/−14) — from TWO commits:
> `1359f5407` (`feat(#3266)`: containment is node-local — local-wins lifecycle
> merge, receive normalisation, signed decontaminate; item 3 part 5) and
> `30fec9b3b` (`fix(#3901)`: an attested cross-id title merge never
> dequarantines a different local row, both backends — the shared
> `attest_dequarantine_target` gate). **The diff is 188 lines, 92 of them
> code** (measured with `git diff -U0`, comment / blank lines stripped: 96),
> so unlike the 2026-09-23 re-issue this one records SUBSTANCE on the wire
> surface, not a comment-only touch. The `AI_MEMORY_FED_*` identifier set is
> IDENTICAL across the range (30 = 30); `src/federation/**` has no diff at all.
> Discharged by full re-issue.
>
> §5.4(2)–(5) were **re-run at `eba96b307`**, not carried forward: the range
> `eae99be43..eba96b307` is 92 commits — the #3266 item-3 landing (parts 2–5,
> the f1 goal-4 FA/FB/FC fixes, the PG stamp/rewind lock-then-merge), #3941,
> #3946, #3942, #3883/#3935, #3937, #3927, #3933/#3934, and the four refs
> landed on 2026-09-26 (#3943, #3953, #3872, #3901) plus the #3960 G6 marker —
> two on the watched surface, all on the binary the legs certify. Every figure
> below was measured on this SHA.
>
> **§5.4(2) posture legs** (evidence: `docs/compliance/evidence/cert-eba96b307/`;
> reproducible with `scripts/recapture-cert-eba96b307-posture.sh`, a copy of
> the #3607 recapture script retargeted to this bundle, whose header declares
> the 22 checks): leg 1 bare — exit **2**, 12 PASS / 10 FAIL; leg 2 hardened,
> gate unarmed — exit **2**, 20 / 2; leg 3 hardened, gate ARMED — exit **1**,
> refuses boot; leg 4 certified configuration (sqlcipher build,
> `ENCRYPT_AT_REST=1`, gate ARMED, `AI_MEMORY_DB_SYNCHRONOUS=FULL`, operator
> key pair) — exit **0**, **22 PASS / 0 FAIL**. The four exit statuses are
> recorded in `cert-eba96b307/posture-legs-exit-codes.txt`.
>
> **§5.4(4)/(7) acceptance battery** — 11 invocations, default features, one
> filter each; **11/11 green, zero failures**:
> `boot_fail_closed_config_3166` 15 · `doctor_posture_exit_code_3003` 2 ·
> `doctor_synchronous_posture_3553` 3 · `federation_catchup_posture_3582` 1 ·
> `federation_namespace_gate_3582` 3 · `federation_peer_posture_3582` 10 ·
> `federation_write_ns_scope_2447` 6 · `posture_control15_pg_resolution_3106` 4 ·
> `--lib enterprise_federation_posture` **39** · `--lib federation::peer_posture` 5 ·
> `--lib cli::backup::tests` 81. The lib slice was run as THREE separate
> invocations. Exact `test result:` lines in `cert-eba96b307/test-results.txt`.
>
> **§5.4(5) removal proof** — `scripts/check-cert-removal-proof.sh`, all 15
> controls, no flags, umask 022: **`overall: PASS`, 15 `[PROVEN]`
> (`broken→RED (rc=101), restored→GREEN (rc=0)` each), 0 `[CERT-RED]`**, rc 0;
> the tracked tree was byte-identical after the run. Full log
> `cert-eba96b307/removal-proof-full.log`.
>
> **§5.4(3)** pg+AGE and the self-hosted federation lanes are cited from CI on
> PR #3931 (the standing promotion-4 carrier), whose merge commit carries this
> exact tree (the merge-base with `release/v1.0.0` is the release tip
> `a1403c742`): `Certified pg+AGE cells (live PG 18.6 + AGE 1.8.0 + pgvector
> 0.8.6)` run [`36253489794`](https://github.com/alphaonedev/ai-memory-mcp/actions/runs/36253489794) (success);
> `Check (macos-fed,enterprise-fed)` in run [`36253489960`](https://github.com/alphaonedev/ai-memory-mcp/actions/runs/36253489960) (success);
> `Postgres ignored tests (sal-postgres --ignored)` run [`36253489868`](https://github.com/alphaonedev/ai-memory-mcp/actions/runs/36253489868) (success).
> `Check (linux-fed,enterprise-fed)` runs on the SAME self-hosted node that
> produced this bundle, and its first attempt (job `108435829070`) FAILED
> while that node was carrying the release builds and the removal proof above:
> one 3-second `wait_until` cell (`auto_atomise::core::test_auto_atomise_inheritance`)
> timed out, and the #1492 per-invocation watchdog (4800 s) terminated the
> suite while tests were still completing (the last `ok` line lands 300 ms
> before the kill — a slow suite, not a hang). The cell passes 3/3 locally on
> this tree under the tier's `--features sal-postgres` (7/7 each run). The job
> was re-run as job [`108461065938`](https://github.com/alphaonedev/ai-memory-mcp/actions/runs/36253489960/job/108461065938)
> once the node was quiet: **success** (18:26–19:42Z), and run `36253489960`
> concluded **success** as a whole. The first attempt is recorded, not hidden:
> a certification whose own evidence run loaded the node it certifies on is a
> fact the reader should have.
>
> Labour split, recorded: GOD (god-zsg, sole merger for the 2026-09-26
> landing) RAN every leg, WROTE this record and generated `MANIFEST.sha256`
> LAST; f2r is asked to VERIFY every number against the committed evidence
> (author ≠ reviewer) — until that is recorded here the re-issue is
> author-attested only.
>
> **Re-issue (2026-09-23, promotion 3 @ `eae99be43`).** The §7 re-cert trigger
> FIRED: two watched federation-wire paths changed between `92209ad91` and
> `eae99be43` — `src/handlers/federation_receive.rs` (+16/−8) and
> `src/handlers/federation_signing_check.rs` (+12/−6), both from ONE commit,
> `37b0c3a8e` (`docs(3750): correct the federation lifecycle-merge comments PER
> BACKEND (no behaviour)`). **The diff is 42 lines (28 insertions / 14 deletions),
> ZERO of them code** — measured with comment lines stripped (`git diff -U0`,
> every `+`/`−` line begins with `//`, `/*`, `*` or is blank). The
> `AI_MEMORY_FED_*` identifier set is IDENTICAL across the range;
> `src/federation/**` has no diff at all. Both facts belong in the record: §7
> is a DIFF-SHAPE trigger with no comment-only carve-out, so **the gate is not
> wrong to fire** — and the measured substance is nil. A record stating only the
> second reads as an excuse; only the first hides what changed. Discharged by
> full re-issue, not by argument (the amendment-without-re-mint route was closed
> by #3556).
>
> §5.4(2)–(5) were **re-run at `eae99be43`**, not carried forward: between the
> two binds rehearsal also took #3877 (record-stop gate fail-CLOSED + fixture
> fix), #3818 (record-stop read-only fence + rework), #3709 (`tls
> init|import|status`), #3823 (plaintext inference-endpoint refusal) and the B7
> allowlist cleanup — none on the watched surface, all on the binary the legs
> certify. Every figure below was measured on this SHA.
>
> **§5.4(2) posture legs** (evidence: `docs/compliance/evidence/cert-eae99be43/`;
> reproducible with `scripts/recapture-cert-3607-posture.py`, whose header
> declares the 22 checks): leg 1 bare — exit **2**, 12 PASS /
> 10 FAIL; leg 2 hardened, gate unarmed — exit **2**, 20 /
> 2; leg 3 hardened, gate ARMED — exit **1**, refuses boot; leg 4
> certified configuration (sqlcipher build, `ENCRYPT_AT_REST=1`, gate ARMED,
> `AI_MEMORY_DB_SYNCHRONOUS=FULL`, operator key pair) — exit **0**,
> **22 PASS / 0 FAIL**. The four exit statuses are recorded in
> `cert-eae99be43/posture-legs-exit-codes.txt`.
>
> **§5.4(4)/(7) acceptance battery** — 11 invocations, default features, one
> filter each; **11/11 green, zero failures**:
> `boot_fail_closed_config_3166` 15 · `doctor_posture_exit_code_3003` 2 ·
> `doctor_synchronous_posture_3553` 3 · `federation_catchup_posture_3582` 1 ·
> `federation_namespace_gate_3582` 3 · `federation_peer_posture_3582` 10 ·
> `federation_write_ns_scope_2447` 6 · `posture_control15_pg_resolution_3106` 4 ·
> `--lib enterprise_federation_posture` **39** · `--lib federation::peer_posture` 5 ·
> `--lib cli::backup::tests` 81. The lib slice was run as THREE separate
> invocations (a single invocation with three positional filters is REFUSED by
> cargo before any test runs — a vacuous leg that certifies nothing). Exact
> `test result:` lines in `cert-eae99be43/test-results.txt`.
>
> **§5.4(5) removal proof** — `scripts/check-cert-removal-proof.sh`, all 15
> controls, no flags: **`overall: PASS`, 15 `[PROVEN]`, 0
> `[CERT-RED]`**, rc 0. Verified non-vacuous by reading broken/restored
> pairs: the mutated controls fail at TEST level (assertion panic), not at
> compile level. Full log `cert-eae99be43/removal-proof-full.log`.
>
> **§5.4(3)** pg+AGE and the self-hosted federation lanes are cited from CI on
> PR #3910 (the standing promotion-3 carrier), whose merge commit carries this
> exact tree: `Certified pg+AGE cells` run [`35800724362`](https://github.com/alphaonedev/ai-memory-mcp/actions/runs/35800724362) (success);
> `Check (linux-fed,enterprise-fed)` run [`35800724328`](https://github.com/alphaonedev/ai-memory-mcp/actions/runs/35800724328) (the linux-fed enterprise-fed job success; the run itself carries one unrelated macOS lib flake, #3916).
>
> Labour split, recorded: f2r RAN the legs; the Conductor WROTE this record;
> f2r VERIFIED every number above against the committed evidence; the
> Conductor generated `MANIFEST.sha256` LAST, after every attested file was
> final.
>
> **Re-issue (2026-09-22, promotion 2 @ `92209ad91`).** The §7 re-cert trigger
> FIRED: two watched federation-wire paths changed between `f32c18dad` and
> `92209ad91` — `src/handlers/federation_receive.rs` and
> `src/handlers/federation_signing_check.rs`. **The diff is 22 lines, ZERO of
> them code.** Measured: with comment lines stripped, BOTH files hash
> IDENTICAL across the two SHAs; the `AI_MEMORY_FED_*` identifier set is
> IDENTICAL; `src/federation/**` has no diff at all. The change is the #3750
> correction of four false in-code comments (one of which claimed
> `merge_inbound` PRESERVES an existing row's `lifecycle_state`, which it does
> not — it resolves by LWW).
>
> §7 states the certification expires on **any** change to the federation wire
> path and carries no comment-only carve-out, so tree-equivalence does not
> discharge it. Nor does an amendment-without-re-mint: that route (used by the
> 2026-08-28 and 2026-09-02 amendments) was closed by #3556, which hardened
> `check-cert-expiry.sh` so predicate (B) requires the banner itself to move
> and predicate (C) fails a LIVE banner over watched drift. **Discharged by
> full re-issue**, not by argument.
>
> §5.4(2)–(5) were **re-run at `92209ad91`**, not carried forward — the same
> batch moved `doctor --posture` check #15 (#3866) and the pg connect funnel,
> so re-citing the `f32c18dad` numbers unmeasured would have been a false
> claim. Every figure below was measured on this SHA.
>
> **§5.4(2) posture legs** (evidence: `docs/compliance/evidence/cert-92209ad91/`):
> leg 1 bare — exit **2**, 12 PASS / 10 FAIL; leg 2 hardened, gate unarmed —
> exit **2**, 20 / 2; leg 3 hardened, gate ARMED — exit **1**, refuses boot;
> leg 4 certified configuration (sqlcipher build, `ENCRYPT_AT_REST=1`, gate
> ARMED) — exit **0**, **22 PASS / 0 FAIL**. Leg 4 carries
> `[PASS] AI_MEMORY_ENCRYPT_AT_REST`, `actual: env=1 sqlcipher_build=true` —
> the check whose rendering #3866 changed; it holds.
>
> **§5.4(4)/(7) acceptance battery** — 11 invocations, default features, one
> filter each; **11/11 green, zero failures**:
> `boot_fail_closed_config_3166` 15 · `doctor_posture_exit_code_3003` 2 ·
> `doctor_synchronous_posture_3553` 3 · `federation_catchup_posture_3582` 1 ·
> `federation_namespace_gate_3582` 3 · `federation_peer_posture_3582` 10 ·
> `federation_write_ns_scope_2447` 6 · `posture_control15_pg_resolution_3106` 4 ·
> `--lib enterprise_federation_posture` **39** · `--lib federation::peer_posture` 5 ·
> `--lib cli::backup::tests` 81. The posture count is **39 where `f32c18dad`
> recorded 38**: the +1 is the `#3866` cell this batch added. Recorded as
> measured rather than reproduced.
>
> **§5.4(5) removal proof** — `scripts/check-cert-removal-proof.sh`, all 15
> controls, no flags: **`overall: PASS`, 15 `[PROVEN]`, 0 `[CERT-RED]`**, rc 0.
> Verified non-vacuous by reading broken/restored pairs: the mutated controls
> fail at TEST level (`test result: FAILED. 0 passed; 1 failed`, assertion
> panic) and not at compile level — a broken leg that merely failed to compile
> would be inconclusive, not a proof.
>
> **§5.4(3)** pg+AGE and the self-hosted federation lanes are cited from CI on
> PR #3903, whose merge commit carries this exact tree.
>
> **Amendment (2026-08-13 re-capture).** The original three-file,
> docs/harness-only delta above describes the CERTIFICATION LANDING at
> `580d8427` and still holds for it: the certified binary at `580d8427`
> IS the binary at `e22bc93c`. The subsequent remediation wave
> (#2915-#2920, #2925-#2927, #2929, merged 2026-08-13) DID change `src/`
> (posture checks #17/#18 in `src/enterprise_federation_posture.rs`,
> `src/cli/doctor.rs`, the #2927 pins-row) and workflows — so the
> re-captured §2/§4 evidence in this directory was produced by the
> RELEASE-BUILT binary at the current release tip (the commit carrying
> this document — see `SANITIZATION.md`, which now pins the producing
> `git rev-parse HEAD`), NOT by the `e22bc93c` binary. The §7 re-cert
> trigger fired for those `src/`/`AI_MEMORY_FED_*` changes and was
> discharged by re-running §5.4(2)/(5) at the new tree — which is the
> whole point of the wave. An auditor reproducing the 18-check/8-FAIL
> legs must build at the SHA `SANITIZATION.md` names, not at `e22bc93c`
> (which yields the pre-#2918 16-check posture).
>
> **Amendment (2026-08-26, PR #3243).** `src/federation/receive.rs`
> catch-up/PULL now runs the stored-namespace probe the push lane
> already ran fail-closed (#3195): a probe **error** skips AND halts
> the watermark (transient → re-pull); a scope **refusal** skips
> without halt. This restores the §7.1 PeerScope control on the PULL
> path (a `public/*`-scoped peer can no longer relocate/clobber an
> out-of-scope `secure/ops` row by serving its id under an in-scope
> claimed namespace). No `AI_MEMORY_FED_*` identifier was added,
> removed, or renamed. The §7 re-cert trigger fired because a watched
> federation-wire path changed; this amendment discharges it. §5.4(2)–
> (5) posture / pg+AGE / adversarial evidence is unchanged.
>
> **Amendment (2026-08-28, #3291 @ `eb7e7f5a`).** Two §7-watched
> federation-wire paths changed when #3291 landed:
> `src/handlers/federation_receive.rs` and
> `src/handlers/federation_signing_check.rs` (`+1` each). Both now
> pass `created_at` into `SignableLink` on `/sync/push` verify so a
> self-signed federated edge attests its own timestamp (RFC-8949
> preimage; domain tag stays `ai-memory/link/v1`; tampered
> `created_at` fails verify). Additive security-hardening — no
> wire/schema/`AI_MEMORY_FED_*` identifier add/remove/rename, no
> certified control removed. The §7 re-cert trigger fired because
> those watched paths changed (the merge was not a PR, so
> `check-cert-expiry.sh` first ran on the push of `eb7e7f5a`). This
> amendment discharges it. **This amendment does NOT re-mint the
> certification** (bind remains `e22bc93c`; the 2026-08-12 5-agent
> adversarial ratification stands). §5.4(2)–(5) re-attested at
> `eb7e7f5a`: posture / adversarial / removal-proof harnesses are
> unchanged; Certified Postgres + AGE + pgvector (#2548) was GREEN on
> parent `e41f9480` (no stack/pin/workflow change in #3291), so
> §5.4(3) holds.
>
> **Amendment (2026-08-28, #3299).** The §7-watched path
> `src/federation/receive_auth.rs` now screens inbound MEMORY metadata
> with a receive-only carve-out: attestation STRING leaves under `_b64`
> / known keys are preserved (the #1844 envelope); hostile OBJECT
> subtrees under those keys are screened (`CarveOutMode::
> ReceiveAttestationLeaves`). Closes the `{*_b64: {api_key: …}}`
> bypass #3269 left on the memory funnel. Additive security-hardening —
> no wire/schema/`AI_MEMORY_FED_*` identifier add/remove/rename, no
> certified control removed. This amendment discharges the §7 trigger.
> **This amendment does NOT re-mint the certification** (bind remains
> `e22bc93c`; the 2026-08-12 5-agent adversarial ratification stands).
> §5.4(2)–(5) re-attested at `00dd0162`: Certified Postgres + AGE +
> pgvector (#2548) GREEN on that tip (run 33182767671); live stack
> 18.6 / 1.8.0 / 0.8.6. No stack/pin/workflow change.
>
> **Amendment (2026-08-28, Wave-2 B5).** The §7-watched paths
> `src/handlers/federation_receive.rs` and
> `src/handlers/federation_signing_check.rs` now refuse `/sync/push`
> writes at ONE record-stop CHOKEPOINT (sqlite:
> `refuse_if_record_stopped` after the db lock; SAL:
> `record_stop_status` before the apply loops). That closed the
> federation-receive sibling class B2 left open; it did **not**
> complete the kill switch (forget / archive / action / lease /
> MCP-stdio write planes were still ungated — Wave-2 B6). Additive
> security-hardening — no wire/schema/`AI_MEMORY_FED_*` identifier
> add/remove/rename, no certified control removed. This amendment
> discharges the §7 trigger. **This amendment does NOT re-mint the
> certification** (bind remains `e22bc93c`; the 2026-08-12 5-agent
> adversarial ratification stands).
>
> **Amendment (2026-08-29, Wave-2 B10 — cert-doc honesty, not a §7
> trigger).** Record-stop *propagation* latency is scoped: SAME-STORE
> (the process that engaged the stop; sqlite in-process flag) is the
> ≤100 ms R45 actuator shape. Cross-node / postgres-pool honor is
> bounded by `RECORD_STOP_REFRESH_TTL_MS = 1000` (~1 s, fail-closed
> single-flight CAS, #3276). No §7-watched path and no
> `AI_MEMORY_FED_*` identifier changed. **This amendment does NOT
> re-mint the certification** (bind remains `e22bc93c`).
>
> **Amendment (2026-08-28, Wave-2 B4).** The §7-watched path
> `src/handlers/federation_receive.rs` now receive-redacts author-less
> catchup-pull rows (`attest_inbound_pull_memory`) before apply: omitting
> `metadata.agent_id` no longer skips the secret screen, and a
> peer-asserted `agent_attested` with no author is claimed-floor.
> Postgres `apply_remote_memory` (not a watched path; sibling of
> `merge_inbound`) now uses `redact_memory_for_receive` so a
> credential-shaped `*_b64` string leaf cannot egress on catchup-pull.
> Additive security-hardening — no wire/schema/`AI_MEMORY_FED_*`
> identifier add/remove/rename, no certified control removed. This
> amendment discharges the §7 trigger. **This amendment does NOT re-mint
> the certification** (bind remains `e22bc93c`; the 2026-08-12 5-agent
> adversarial ratification stands).
>
> **Amendment (2026-08-28, Wave-1 C3).** Cert-doc honesty only — no
> federation-wire / `AI_MEMORY_FED_*` identifier add/remove/rename.
> (a) §6 now **names** equivocation runtime detection/eviction as
> v1.x-deferred ([#2002](https://github.com/alphaonedev/ai-memory-mcp/issues/2002));
> only the proof-format ships. (b) §3 cites current-triple GREEN run
> [`33182767671`](https://github.com/alphaonedev/ai-memory-mcp/actions/runs/33182767671)
> (head `00dd0162`, Certified Postgres + AGE + pgvector, conclusion
> `success`). (d) §1/§2/§7 bare-line anchors refreshed to the current
> tree (symbols intact; numbers had rotted). **This amendment does NOT
> re-mint the certification** (bind remains `e22bc93c`).
>
> **Amendment (2026-08-29, C3 follow-up — cert-55 20-check recapture).**
> Four-leg `doctor --posture enterprise-federation` evidence re-captured
> at certified tip `23f943ca` (20 checks measured: bare 10 FAIL / 10 PASS exit 2;
> hardened non-sqlcipher 2 FAIL / 18 PASS exit 2 with 27/27 knobs at
> floor; boot-gate armed exit 1; sqlcipher certified 20 PASS exit 0).
> Committed under `docs/compliance/evidence/cert-55/`. No federation-wire
> / `AI_MEMORY_FED_*` identifier add/remove/rename. **This amendment does
> NOT re-mint the certification** (bind remains `e22bc93c`). `cert-54/`
> remains the removal-proof evidence of record.
>
> **Amendment (2026-08-29, B17-B3 federation-wire HARDENING @
> `eaa56647`).** Two federation-identity fail-closed paths landed with
> B17-B3 (#3229 / #3232 / #3233 / #3234). The §7-watched path
> `src/federation/receive.rs` now **halts the catchup watermark** on a
> recoverable skip of a *delivered* row (namespace-scope or content
> attestation) so skipped inbound rows are retried — not leapt past via
> `next_since` (#3233; distinct from the #3195 apply-`Err` halt and the
> #2441 empty-window advance). Independently, `src/identity/verify.rs`
> `lookup_peer_public_key` now reads only `<id>.pub` via `load_public`
> (#3229): an unloadable/loose-mode `.priv` no longer collapses to
> "unenrolled", so a forged inbound link from that peer is
> signature-rejected rather than landing `attest_level=unsigned`.
> Additive security-hardening — no wire/schema/`AI_MEMORY_FED_*`
> identifier add/remove/rename, no certified control removed. The
> certified enterprise-federation posture is UNCHANGED/hardened from
> `e22bc93c`. The §7 re-cert trigger fired because a watched
> federation-wire path changed (B17-B3 merged without this ledger
> entry; `check-cert-expiry.sh` first ran on the push of `eaa56647`).
> This amendment discharges it against `eaa56647`. **This amendment
> does NOT re-mint the certification** (bind remains `e22bc93c`; the
> 2026-08-12 5-agent adversarial ratification stands).
>
> **Amendment (2026-09-02, #3422 @ `048ee7b9`, pushed in `e35ce473`).** The
> §7-watched path `src/handlers/federation_receive.rs` changed by **85
> inserted lines, all inside `#[cfg(test)] mod tests`** (one regression test,
> `pg_authored_row_reverifies_after_the_timestamptz_round_trip_3422`): no
> production line in any watched federation-wire path changed, no
> wire/schema/`AI_MEMORY_FED_*` identifier was added, removed or renamed, and
> no certified control (§7.1 PeerScope, signature verification, quarantine)
> was removed. The behaviour the test pins lives in the attestation funnel
> (`identity::attest::canonicalize_attested_created_at`, #3422): the
> `created_at` a signed pre-image may carry is NARROWED to the one RFC3339
> rendering both storage backends return, so a postgres-authored row whose
> stamp was re-rendered by `TIMESTAMPTZ` now re-verifies on receive instead
> of being skipped as unverifiable — a fail-closed narrowing of the accepted
> pre-image set, not a new acceptance path (Fable 5.1 code + security review
> on #3422). The §7 re-cert trigger fired because a watched path changed in
> the batch push `d41050df..e35ce473` without this ledger entry
> (`check-cert-expiry.sh`, run 33599061386). This amendment discharges it
> against `e35ce473`. **This amendment does NOT re-mint the certification**
> (bind remains `e22bc93c`; the 2026-08-12 5-agent adversarial ratification
> stands). §5.4(2)–(5) will be re-attested at the post-fix-wave
> rebuild-redeploy-retest pass on f1+f2, where the full federation battery
> re-runs on the recompiled binary; until then the Certified Postgres + AGE +
> pgvector (#2548) workflow is GREEN on `e35ce473` (run 33599061424).
>
> **Amendment (2026-09-04, #3464 proof-of-possession hardening).** The
> §7-watched federation receive paths changed to remove transported agent
> public keys as an enrollment authority and to re-verify a presented write
> signature against the bounded historical key candidates for its signed
> `created_at`. Generic import, sync, and federation traffic can no longer
> plant or replace an `_agents` trust anchor; an existing identity advances
> only through predecessor-signed lineage or verified guardian recovery.
> Candidate selection uses the same inclusive ±300-second skew admitted at
> live write time and upgrades only when exactly one historical key verifies;
> missing, ambiguous, malformed, or forged evidence fails closed to the
> surface's documented refusal/claimed floor. No `AI_MEMORY_FED_*` identifier
> or certified deployment knob changed, and no private key crosses the wire.
> SQLite and native PostgreSQL regressions cover forged generic writes,
> old/new-key skew boundaries, ambiguity, replay, revoked-key reuse, and
> successful rotation. This change **fires §7**: certification of the affected
> wire path remains **expired pending re-validation and re-issue by Fable**.
> This coder change does not re-mint the certification or approve its own
> control; the historical certification bind remains `e22bc93c`.
>
> **Amendment (2026-09-05, #3502 — §7 EXPIRY RECORD, certification VOID).**
> Three §7-watched federation-wire paths changed:
> `src/federation/receive_auth.rs`,
> `src/handlers/federation_receive.rs` and
> `src/handlers/federation_signing_check.rs`. The change makes a per-item
> attestation refusal on `/sync/push` VISIBLE — the response now carries
> `attestation_rejections: [{memory_id, cause}]` on both backends (and on the
> 429 quota short-circuit) with a matching cause-specific receiver WARN, so a
> signed write the receiver cannot verify no longer disappears behind a `200`
> with only an anonymous `skipped` counter (the #2444 "reports success while
> doing nothing" shape). `receive_auth.rs` gains ONE observability-only cause
> token, `no_eligible_key_at_created_at`, splitting "the author IS enrolled
> here but had no key live at the signed `created_at`" out of
> `unenrolled_author_strict`, whose operator remedy is the opposite. The two
> receive twins' hand-copied WARN cascades are replaced by one shared funnel
> so the taxonomy cannot drift between sqlite and postgres. **No protocol or
> authorization semantics changed:** the same rows are accepted and the same
> rows are refused as before this change, no `AI_MEMORY_FED_*` identifier was
> added, removed or renamed, no schema rung was cut (still v97), no `PeerScope`
> / signature-verification / quarantine control was removed or weakened, and
> the #3464 timestamp-eligible key resolver is kept EXACTLY as certified —
> #3502 explicitly re-affirmed it rather than loosening it. The delta is
> strictly MORE observable, never weaker. **This coder change does NOT re-mint
> the certification and does not approve its own control:** it records the
> expiry. Re-running §5.4(2)–(5) on the certified tier and re-issuing this
> document against the new SHA is a Conductor task tracked by
> [**#3501**](https://github.com/alphaonedev/ai-memory-mcp/issues/3501).
> Historical bind remains `e22bc93c`.
>
> **Amendment (2026-09-07, #3515 — test-fixture seeding, not a §7 wire
> change; Conductor record on the READY #4 chain merge).** Two §7-watched
> paths changed, `src/federation/mod.rs` (+37) and
> `src/federation/push_dlq.rs` (+6), and BOTH deltas live entirely inside
> `#[cfg(test)]` modules (`federation::tests` and
> `push_dlq::replay_arm_tests`): the test fixtures now seed the process-wide
> `GOVERNANCE_PRE_ACTION` wire-action hook via
> `governance::wire_check::ensure_installed_for_test()` so the quorum /
> id-drift / retry / DLQ-replay assertions stop deciding a scheduling race
> under `--features sal,sal-postgres --lib` parallelism, plus one structural
> pin (`build_config_seeds_the_wire_action_gate_3515`) that fails loudly if
> the seed is removed. **No shipped code path changed:** nothing outside a
> test module, no wire/schema change, no `AI_MEMORY_FED_*` identifier was
> added, removed or renamed (set-diff empty at the merge-base and at HEAD),
> no certified control was removed or weakened, and the test-support seam is
> `cfg(test)`-only. This amendment discharges the §7 trigger for the #3515
> touches. **It does NOT re-mint the certification**, which remains **VOID
> pending the #3502 re-validation and re-issue tracked by #3501.**
> Historical bind remains `e22bc93c`.
>
> **Amendment (2026-09-07, #3472 — wake-plane DISCLOSURE, not a §7
> trigger).** §6 now names the v1.0.0 wake plane (EPIC #3466) as
> transport-only, content-free, and outside this certification, and §4's
> live-harness reconciliation records the `wake_backstop_always_armed_3472`
> removability row (14 -> 15 live rows). **Documentation and one harness MAP
> row only — no production line changed.** No §7-watched federation-wire
> path was touched, no `AI_MEMORY_FED_*` identifier was added, removed or
> renamed, no schema rung was cut, and no certified control was removed or
> weakened. The wake plane consults no federation verdict and no federation
> verdict consults it, so the coverage claims in §1-§4 are unaffected: the
> entry NARROWS what a reader may bet on rather than widening it. **This
> amendment does NOT re-mint the certification** (bind remains `e22bc93c`;
> the 2026-08-12 5-agent adversarial ratification stands, and the #3502
> expiry record above is untouched — re-issue remains the #3501 Conductor
> task).
>

---

## 1. The trust boundary (what is certified)

The **enterprise-federation certified configuration** is a fleet of ai-memory
v1.0.0 nodes deployed with the **`asi-hard` security posture** AND the
federation-confinement env surface set, running a **sqlcipher-built binary**
with at-rest encryption on. It is machine-checked by:

```
ai-memory doctor --posture enterprise-federation   # exits non-zero on ANY deviation
```

**Certified scope (the unit).** 500–1000-agent clusters composed of
≤ 50-peer federation blocks (the substrate's own T6 = 1000+ / 50-peer ceiling).
**NOT** a 1M-agent single fabric — see §6.

> **What "scope" means here — this is a trust-boundary / security
> certification inside an ARCHITECTED deployment envelope, not a
> validated-capacity claim.** The 500–1000-agent / ≤ 50-peer figure is a
> **derived topology ceiling**, and it carries the same qualifier
> `docs/federation.md` carries ("Design scale envelope (derived topology
> ceiling)"): **the PEER dimension is now MEASURED — a real enrolled
> full mesh at N = 2, 5, 10, 25 and 50 peers on a single host (every
> rung fully converged; aggregate /sync/push fan-out rises through
> N=25 and then declines from N=25 to N=50 — the ~50-peer ceiling made
> measured, not just architected), with the largest CROSS-HOST
> measured federation still 2 nodes — while the 500–1000 AGENT figure
> remains ARCHITECTED, not measured: no agent population of that size
> has been run** (methodology + numbers:
> `docs/bench/capacity-envelope-2921.md`, the
> [#2921](https://github.com/alphaonedev/ai-memory-mcp/issues/2921)
> capacity bench;
> [#2438](https://github.com/alphaonedev/ai-memory-mcp/issues/2438), the
> scope reset that retired the 1M claim, is CLOSED and is not the bench
> tracker).**
> Scale past one cluster by adding independent clusters, never by
> growing one mesh past the ~50-peer ceiling.
>
> Read that as a **limit on what is certified**, in both directions:
>
> **What IS certified:** that the five trust-boundary guarantees
> below hold — confinement, peer attestation, per-actor attestation of
> authority-granting writes, at-rest confidentiality, and a
> tamper-evident audit spine. Those are security properties, and they
> are evidenced by executed negative tests, a machine-checked posture
> gate, and mechanical removal proofs (§2, §4).
>
> **What is NOT certified:** that a 1000-agent / 50-peer deployment
> *performs* — no throughput, latency, or saturation figure is
> certified here, and none should be inferred from the envelope
> (see §6). The envelope states the topology this certification's
> reasoning was scoped to, **not** a capacity the substrate has been
> measured to sustain.
>
> A Fortune-500 reading this should take it as: *the trust boundary has
> been adversarially tested and mechanically proven load-bearing at this
> shape*, and separately: *peer-count behaviour is measured to 50 on one
> host and 2 cross-host; the AGENT capacity of that shape is unmeasured
> and must be established on your own hardware before you size against
> it.*

**What the boundary guarantees, stated precisely.** Under this configuration:

1. **Inbound writes are namespace-confined.** An enrolled peer scoped to
   `team-x/**` cannot write, relocate, delete, rebind-governance, or resolve a
   coordination checkpoint for any namespace outside its declared scope. This
   is enforced at the runtime `/sync/push` guards, not merely documented — and
   each guard is proven load-bearing (§5.4.5, see §4). **After #3582** an
   *absent* `AI_MEMORY_FED_PEER_ATTESTATION` map is itself a refusal on
   both backends: inbound namespace writes and catchup pulls no longer
   proceed under faith replication. A valid `{}` permits boot while
   denying all peers. Standard may set
   `AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE=0` for the legacy opt-out;
   `asi-hard` refuses that override and also refuses boot when explicit
   federation peers are configured without a usable allowlist.
2. **Peer identity is attested, and the outer transport gates are
   no-disable under `asi-hard`.** Peer enrollment is required
   (`AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT`), per-message Ed25519 signatures +
   nonce freshness are required (`AI_MEMORY_FED_REQUIRE_SIG`/`_NONCE`),
   inbound writes are namespace-confined
   (`AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE`), and outbound peer server
   certs are verified (`AI_MEMORY_FED_REQUIRE_SERVER_VERIFY`). **All five are
   pinned by `asi-hard`** — the four outer federation-transport gates were
   added to the `asi-hard` `KNOBS` SSOT in #3033 (they default fail-closed at
   v1.0.0 and now additionally cannot be DISABLED under the hardened posture:
   an `asi-hard` daemon with any of them set falsy REFUSES to boot). Before
   #3033 these four were secure-by-default but NOT covered by the
   `asi-hard` "no-disable" contract, so this clause over-stated the
   guarantee for the raw `asi-hard` posture (the enterprise-federation
   posture gate already checked them via `evaluate` checks #3-#6).
3. **Authority-granting federated writes are per-actor attested** — transitions
   (`_REQUIRE_TRANSITION_SIG`), checkpoint resolutions (`_REQUIRE_CHECKPOINT_SIG`),
   relayed content (`_REQUIRE_WRITE_SIG`) and signals (`_REQUIRE_SIGNAL_SIG`) all
   default fail-closed at v1.0.0.
4. **At-rest confidentiality is two independent gates, not one.** The
   certified configuration requires **both**:
   - **Whole-DB:** a **sqlcipher-built** binary (`--features sqlcipher`)
     plus a mandatory `AI_MEMORY_DB_PASSPHRASE` (set via
     `--db-passphrase-file`). A sqlcipher build that is started without
     the passphrase **hard-refuses to open any database**
     ([`StorageError::SqlcipherMissingPassphrase`](../../src/storage/error.rs),
     raised by [`apply_sqlcipher_key`](../../src/storage/connection.rs)).
   - **Per-content envelope:** `AI_MEMORY_ENCRYPT_AT_REST=1` seals each
     memory's `content` under a per-agent X25519 / ChaCha20-Poly1305
     envelope (`src/encryption/mod.rs`, `ENV_ENCRYPT_AT_REST` at
     `:585`). This is **not** the same control as SQLCipher, and it is
     **not** end-to-end across federation (see the
     [certification scope statement](#certification-scope-statement-for-the-v100-ga-candidate-8262)).

   **Control #15 is BACKEND-AWARE (#3061) — and the two backends carry
   two DIFFERENT strengths of assurance. Read this before trusting a pg
   PASS.** Posture check #15 resolves the backend from the store URL the
   process will open (`store_url::resolve_store_url` /
   `is_postgres_url`, the same detector as the #2679 wrong-store
   refusal):

   - **sqlite / sqlcipher → STRUCTURAL, machine-proven.** The exact
     pre-#3061 predicate is unchanged (byte-identical): a
     `--features sqlcipher` build with `AI_MEMORY_ENCRYPT_AT_REST=1`.
     The control is a machine-checked property of the running binary.
   - **postgres → OPERATOR-VOUCHED, a COMPENSATING control (NOT
     machine-proven encryption).** sqlcipher is a SQLite build feature
     and cannot encrypt a postgres volume, so #15 was previously
     *unsatisfiable* on pg — `all_pass` could never be true and the #17
     boot gate could never arm a certified pg node. On a `postgres://`
     DSN #15 now passes iff **both**: (a) the DSN pins TLS
     `sslmode=verify-full` — **machine-checked** from the DSN, full
     server-cert-chain + hostname verification of the key material in
     flight — **and** (b) `AI_MEMORY_PG_AT_REST_ATTESTED=1` — an
     **operator vouch**, recorded verbatim in the posture output, that
     the postgres data volume/tablespace is encrypted at rest
     (LUKS/dm-crypt, cloud-provider volume encryption, or postgres TDE).
     **The daemon cannot prove its underlying block device is
     encrypted**, so the attestation half is honor-system: CI can prove
     the gate ROUTES and #17 ARMS, but it **cannot** prove the pg volume
     is actually encrypted. Treat a pg #15 PASS as *"TLS is verify-full
     AND the operator has attested at-rest encryption"*, never as
     *"at-rest encryption is machine-proven"*. **pg-native TDE as a
     machine-checked control is deliberately NOT claimed for GA.** An
     operator who sets the attestation without encrypting the volume has
     mis-certified their own node — the posture output names exactly what
     was machine-checked vs vouched so an auditor can see the seam.

   **Backend resolution is ENV/FILE-only (#3061 F3).** `doctor --posture`
   resolves the backend from `AI_MEMORY_STORE_URL_FILE` /
   `AI_MEMORY_STORE_URL` — it does **not** see `serve`'s `--store-url`
   argv. So `doctor --posture` and `ai-memory audit bootstrap-node` MUST
   run in the **identical store environment as `serve`**: a pg node whose
   DSN is passed only on `serve --store-url postgres://…` must ALSO export
   `AI_MEMORY_STORE_URL`, or control #15 evaluates the sqlite/sqlcipher
   branch and `bootstrap-node` fail-closes on the wrong store. Under
   systemd, run both with the daemon's exact `EnvironmentFile`.

   `ai-memory doctor --posture` **never migrates or writes the database**
   (`evaluate` itself is database-free; since #3553 the verb reads exactly
   ONE thing on a read-only connection it opens itself — the live
   `PRAGMA synchronous`, per-connection and this-process only — to
   corroborate check #21); a doctor PASS does not prove the passphrase is
   present or that a row would decrypt. Boot-gate self-attestation and the FED-RQ-03 posture pin
   landed 2026-08-13 (#2911 items 1-2, PR #2918 — checks #17/#18);
   the remaining code-side follow-ups (pin-file parse; doctor attests
   its own process, not a running daemon) are #2911 items **3-4**,
   OPEN in [#2911](https://github.com/alphaonedev/ai-memory-mcp/issues/2911).
5. **The audit spine is tamper-evident** (append-only `signed_events` cross-row
   hash chain + off-table watermark + witness anchor), with the honest residual
   bounds stated in `SECURITY.md`/`signed_events.rs`.

   **A bare store-only migration is NON-certifiable / born DIRTY, and a
   SINGLE idempotent command brings it up (#3016/#3067).** A node whose
   data was copied without its `signed_events` spine (e.g. 7,889
   memories, `signed_events = 0`) has NO tamper-evident history: under
   the certified (`asi-hard`) audit require-modes
   (`AI_MEMORY_REQUIRE_WITNESS` / `_ROLE_SEPARATION` /
   `_IDENTITY_LINEAGE`, all pinned to `1`), an empty spine convicts on
   the witness + identity-lineage verdicts, so `ai-memory
   verify-audit-trail` exits **1**. The migration path deliberately does
   **NOT** copy or re-sign `signed_events` across backends (a
   chain-identity / `db_id` fork is irreversible-if-wrong). Bring the
   node up with the ONE idempotent command **`ai-memory audit
   bootstrap-node`**, which runs the existing operator-ceremony
   enrollment (identity-lineage GENESIS + audit-head witness anchor) and
   **REFUSES to report the node certified until `verify-audit-trail`
   exits 0**, printing the exact remaining ceremony on a refusal. The
   certified verdict is **fail-closed against the ambient env**:
   `verify-audit-trail` only convicts a lane whose require-mode is armed
   in-process, so `bootstrap-node` reports CERTIFIED-READY **only when
   all three certified audit require-modes** (`AI_MEMORY_REQUIRE_WITNESS`
   / `_ROLE_SEPARATION` / `_IDENTITY_LINEAGE`) **are armed AND the verify
   is clean under them** — it names exactly which modes were armed, so a
   bare provisioning shell that arms none can never print a "certified"
   that exercised nothing. (Witness needs an enrolled witness custody
   key; role separation on a fresh node needs a recorder custody key — a
   judge pubkey with no verdict checkpoint is permanently `Missing`, an
   out-of-band operator prerequisite bring-up VERIFIES.) It is a
   *command*, never a runbook checklist, so a provisioning system runs
   it unattended and a node that fails its own verify never claims cert.
   Distinct-custody trust (witness / recorder / judge / stopper keys)
   stays operator custody — bring-up VERIFIES it and NAMES anything
   missing, it never mints it. The postgres spine-WRITE twin is deferred
   (like the pg re-anchor twin #2217); the born-dirty verify GATE has a
   shipped pg twin (`verify_audit_trail_postgres`).

> **`AI_MEMORY_ADMIN_HEADER_TRUST=1` is certified ONLY for the
> single-fingerprint mTLS-proxy topology.** (#3065) Header-asserted identity —
> trusting a bare `X-Agent-Id` request header to name the caller — is sound
> **only** when the daemon sits behind **exactly one** mTLS proxy whose client
> cert is the sole fingerprint in the inbound `--mtls-allowlist`, and **custody
> of that proxy cert stays operator-held**. One client cert ⇒ one asserted
> identity. It does **NOT** defend a **stolen or over-broad** proxy cert: anyone
> holding an allowlisted client cert can assert **any** agent id, so a
> multi-fingerprint allowlist under header-trust is a fleet-wide impersonation
> lever. This is the ratified cert scope (500–1000 agents behind ONE proxy cert,
> ≤ 50 peers). Under the certified / `asi-hard` posture the daemon **refuses to
> boot** when `AI_MEMORY_ADMIN_HEADER_TRUST=1` AND per-agent binding is inactive
> (`AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY` is not `enforce` AND zero
> `agent_api_keys` enrolled) AND the inbound mTLS allowlist does **not** admit
> **exactly one** fingerprint — refusing both `> 1` (multiple certs each free to
> assert any identity) **and** `0` (no `--mtls-allowlist` at all: header-trust
> with no client-cert layer, which nothing in the posture checks / `asi-hard`
> KNOBS otherwise requires — strictly more exposed, not less). Decided **once at
> boot**, never a per-request flip (`admin_header_trust_boot_refusal`,
> `scripts/check-cert-removal-proof.sh`). The by-the-book single-proxy-cert
> stand-up (**exactly one** fingerprint) is unaffected. The full per-agent cert →
> `X-Agent-Id` enrollment lane (the `agent_api_keys` per-agent binding) is
> deferred — see [#2044](https://github.com/alphaonedev/ai-memory-mcp/issues/2044).

### Certification scope statement for the v1.0.0 GA candidate ([#8262](https://github.com/alphaonedev/ai-memory-mcp/issues/8262))

> Pinned to chain tip `89cdc32c83d347de5d63ac62f5edfa9ee973940f`; the audit umbrella is [#8268](https://github.com/alphaonedev/ai-memory-mcp/issues/8268). Each
> line is one claim, its tracking issue and, where code enforces it, the `file:line` at that SHA. This
> statement does not re-mint the certification (the bind and expiry record above are unchanged).

**Claimed for the GA candidate (IN; certification re-issue under [#6063](https://github.com/alphaonedev/ai-memory-mcp/issues/6063)):**

- Federation transport is mTLS, and outbound peer server-certificate verification is on by default and
  refuses the skip flag ([#2448](https://github.com/alphaonedev/ai-memory-mcp/issues/2448), [#232](https://github.com/alphaonedev/ai-memory-mcp/issues/232), closed; `src/tls.rs:114`, `src/tls.rs:1200-1203`, asi-hard pin
  `src/security_profile.rs:461-463`).
- `sync/since` is peer-scoped while the operator bypass `AI_MEMORY_FED_SYNC_TRUST_PEER=1` is unset: a peer
  without a scope allowlist receives an empty envelope, and rows are filtered by namespace and
  private-scope visibility ([#948](https://github.com/alphaonedev/ai-memory-mcp/issues/948), closed; `file:line` at merge `ffc54bd50`;
  `src/handlers/federation_sync_since.rs:289-296`, `:358`, `:366`). With the bypass set to `1`
  (`src/federation/peer_attestation.rs:390-392`, consumed at `src/handlers/federation_sync_since.rs:289`)
  an unscoped peer receives a full dump of every row in an allowed namespace and the private-visibility
  filter is skipped, so the empty-envelope and private-visibility claim does not hold under it. The bypass is
  outside the asi-hard KNOBS set; only the enterprise posture doctor flags it (check 13,
  `src/enterprise_federation_posture.rs:516-531`; evidence
  `docs/compliance/evidence/cert-385da3a05/posture-*.out`).
- Every shape requires TLS and refuses plaintext peers (`src/config/shape.rs:173-174`); the Federated and
  Hive shapes force governed namespaces (`src/config/shape.rs:190-194`), and Production defaults to them.
- At-rest AEAD envelope encryption is available and OFF by default (`AI_MEMORY_ENCRYPT_AT_REST=1` or
  `[encryption] at_rest = true`; `src/config.rs:3592-3593`); it is not applied on the wire.
- rustls is at the audited version 0.23.46 with RUSTSEC-2026-0285 fixed ([#3821](https://github.com/alphaonedev/ai-memory-mcp/issues/3821), closed;
  `Cargo.lock:3620-3621`).
- Provenance links refuse a cycle-closing edge, including equal-instant pairs ([#3041](https://github.com/alphaonedev/ai-memory-mcp/issues/3041), closed;
  `src/storage/mod.rs:9512-9514`).
- Encryption in transit ([#3824](https://github.com/alphaonedev/ai-memory-mcp/issues/3824)) and setup simplicity ([#3830](https://github.com/alphaonedev/ai-memory-mcp/issues/3830)) are closed as met.
- Quarantine of unattributed inbound writes on Production, Federated and Hive ([#2967](https://github.com/alphaonedev/ai-memory-mcp/issues/2967), closed;
  landed by PR [#8269](https://github.com/alphaonedev/ai-memory-mcp/pull/8269) as merge `ffc54bd50`, `file:line` at that SHA): the `federated`,
  `hive` and `production` shapes pin `AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED` on at boot when it is unset
  (`src/config/shape.rs:198-202`, `:672-684`). On `federated` and `hive` a non-truthy value refuses boot (a
  FLOOR, `src/config/shape.rs:616-633`); on `production` the always-engaged `asi-hard` floor refuses it
  (`src/security_profile.rs:426-430`). The `/sync/push` reader shares that truthiness grammar
  (`src/federation/receive_auth.rs:645-649`). `singleton` and `team` keep the permissive default unless
  `asi-hard` is selected.

**In scope for v1.0.0 GA, certification issued on landing (not certified today):**

- Federation end-to-end content encryption, variants A and B, is in scope for v1.0.0 GA and is delivered by
  [#8278](https://github.com/alphaonedev/ai-memory-mcp/issues/8278). The certification is issued only when #8278 has landed on
  release/v1.0.0 with its tests green.
  Until #8278 lands, the shipped guarantee for federation content is the mTLS transport only: peers
  replicate and store plaintext content. Isolation between distrusting tenants is by disjoint deployments.
  [#1968](https://github.com/alphaonedev/ai-memory-mcp/issues/1968) was closed with the `deferred-v1.x` label and is superseded by #8278.

**Fail-closed controls required for GA that are NOT yet landed at the pinned SHA.** Each is claimed only
when its issue closes with a landed SHA on the GA candidate. At the pinned SHA the default is the
permissive one named here, so a reader must not assume the control:

- Cert-to-peer binding enforced ([#8260](https://github.com/alphaonedev/ai-memory-mcp/issues/8260), open): the default is `warn` (`src/tls.rs:474`) and a mismatch
  is allowed (`src/handlers/federation_receive.rs:199-202`).
- Refusal of Claimed (header-asserted) identity on Production, Federated and Hive ([#8265](https://github.com/alphaonedev/ai-memory-mcp/issues/8265), open): the
  principal is `Claimed` today (`src/identity/authority.rs:99-101`).

**NOT claimed for v1.0.0 (each is named so the certified claim is unambiguous):**

- Postgres-native TDE as a machine-checked control is deliberately NOT claimed for v1.0.0: at-rest posture
  on the postgres tier is operator-attested through `AI_MEMORY_PG_AT_REST_ATTESTED`
  ([#8284](https://github.com/alphaonedev/ai-memory-mcp/issues/8284), the operator ruling on a machine proof is still open; audit umbrella
  [#8268](https://github.com/alphaonedev/ai-memory-mcp/issues/8268)).
- Curator namespace-scoped mode: the curator daemon is root-equivalent (cross-tenant `for_admin` reads,
  `src/curator/reflection_pass.rs:125-127`; [#8264](https://github.com/alphaonedev/ai-memory-mcp/issues/8264), open, operator milestone decision).
- Batman Form 2 synchronous atomisation on postgres: sqlite and MCP stdio only, postgres reports
  `skipped_backend_unsupported` ([#8255](https://github.com/alphaonedev/ai-memory-mcp/issues/8255), open; `docs/atomisation.md:100-102`).
- Top-shelf encryption documentation ([#3833](https://github.com/alphaonedev/ai-memory-mcp/issues/3833), closed with the `deferred-v1.x` label).
- Singleton and Team shapes keep allow-on-silence namespace governance by default
  (`src/config/shape.rs:191`; [#3125](https://github.com/alphaonedev/ai-memory-mcp/issues/3125), open).

---

## 2. §5.4(2) — machine-checked posture (LOCALHOST-VERIFIED)

`ai-memory doctor --posture enterprise-federation` renders PASS/FAIL per
requirement and **exits non-zero on any deviation of the running process**
(the ruling's "a non-zero exit is falsifiable" bar). [`run_posture`](../../src/cli/doctor.rs)
returns **0 iff all 25 checks pass, else 2**
(the posture grew 16 → 18 when #2918/#2911 landed checks #17
boot-refusal-env self-attest and #18 FED-RQ-03, then **18 → 19 when #2954
landed check #19 append-only-audit-spine-armed** — append-only spine ON
AND the daemon audit signing key armed, so a federation newer-wins
supersede leaf is SIGNED, not unsigned theater — then **19 → 20 when #2991
landed check #20 R40-escalate-producer-armable** — approver keys enrolled so
the wired L1-6 escalate producer routes to a SATISFIABLE signed-approval gate
rather than parking a forever-un-approvable pending — then **20 → 21 when
#3553 landed check #21**, the `PRAGMA synchronous` durability posture, and
**21 → 22 when #3199 landed check #22 backup-manifest-signing**: the operator public key
`restore` verifies backup manifests against resolves, and any local operator
signing key matches it; in a `sal-postgres` build a postgres backend is checked
the same way, because its PostgreSQL-native backups are signed with the same
keys (#10021); in any other build a postgres backend is `N/A` PASS, where
`ai-memory backup` is SQLite-only), then **22 → 23 when #9996 landed check #23
outbound-scope**: every configured peer has an explicit outbound namespace
scope narrower than all namespaces: an unscoped peer or an explicit `**`
scope fails the row). The four-leg capture
below was taken 2026-08-13 on the release-built binary at the
post-remediation tree (the merged cert wave: #2915-#2920, #2925-#2927,
#2929); raw output in `docs/compliance/evidence/cert-54/` (see that
directory's `SANITIZATION.md` + `MANIFEST.sha256`):

> **Evidence note (2026-08-29 recapture, `cert-55/`):** the four-leg
> §2 captures are **measured** at 20 checks on the release-built binary
> at `23f943ca` (Wave-2 B10 certified tip). [`ENTERPRISE_FEDERATION_CHECK_COUNT`](../../src/enterprise_federation_posture.rs)
> was 20 at that tip (it is 23 on the current tree). Raw output in
> `docs/compliance/evidence/cert-55/` (`SANITIZATION.md` +
> `MANIFEST.sha256`). The `cert-54/` 18-check captures (2026-08-13)
> remain the removal-proof evidence of record; they are **not** the
> posture-leg evidence of record after this recapture. Bind stays
> `e22bc93c` (this recapture does not re-mint).
>
> **Evidence note (#3607, re-bind 2026-09-12; first recapture 2026-09-11 at `b0483115`):** the four-leg captures were
> **re-measured at 22 checks** on release-built binaries of the bound tip
> `ab6f2175` (`docs/compliance/evidence/cert-3607/`, `SANITIZATION.md` +
> `MANIFEST.sha256`): bare 12 PASS / 10 FAIL (exit 2); hardened
> non-sqlcipher 20 / 2 (exit 2, the same two remaining); boot gate armed →
> refuses to boot (exit 1); sqlcipher + `ENCRYPT_AT_REST=1` + boot gate →
> **22 PASS / 0 FAIL (exit 0)**, with check #21's live `PRAGMA synchronous`
> observed on an encrypted fixture store and check #22's operator key pair
> present in the key directory. `cert-3607/` is the posture-leg evidence of
> record; the `cert-55/` 20-check captures are dated history. The table
> below reads at 22 checks.
>
> **Evidence note (f32c18dad re-issue, 2026-09-21):** the four-leg captures
> were **re-measured at 22 checks** on release-built binaries of the v1.0.0
> promotion tip `f32c18dad` (`docs/compliance/evidence/cert-f32c18dad/`):
> bare 12 PASS / 10 FAIL (exit 2); hardened non-sqlcipher 20 / 2 (exit 2,
> the same two remaining); boot gate armed → refuses to boot (exit 1);
> sqlcipher + `ENCRYPT_AT_REST=1` + boot gate → **22 PASS / 0 FAIL (exit 0)**
> — identical to the `ab6f2175` bind. `cert-f32c18dad/` is the posture-leg
> evidence of record after this re-issue; `cert-3607/` is dated history. The
> table below reads at 22 checks and is unchanged by this re-bind.

| Environment | Exit | Result |
|---|---|---|
| Bare (`AI_MEMORY_NO_CONFIG=1`, no posture knobs) | **2** | `overall: FAIL`, **exactly 10 `[FAIL]` rows of 22** (named below; `cert-3607/posture-bare-env.out`) |
| Fully hardened, **non-sqlcipher** binary, boot gate not armed | **2** | `overall: FAIL`, exactly TWO remaining: `AI_MEMORY_ENCRYPT_AT_REST` (requires `--features sqlcipher`) and `AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE` (the boot gate itself, unset on this leg by construction). Pins **27/27** at floor at the bound tip (pre-#3124; a post-#3124 re-bind measures 28/28). |
| Same hardened non-sqlcipher env **with the boot gate ARMED** | **1** | the binary **refuses to boot**, naming the below-floor control (`posture-hardened-boot-refusal.out`) — #2911 item 1's enforcement demonstrated, not merely reported |
| Fully hardened, **sqlcipher** binary + `ENCRYPT_AT_REST=1`, boot gate ARMED | **0** | `overall: PASS` (`cert-3607/posture-sqlcipher-pass.out`; 22 `[PASS]`, 0 `[FAIL]`) — the certified configuration boots under the armed gate and passes clean |

(The four exit statuses **2 / 2 / 1 / 0** are recorded in
`docs/compliance/evidence/cert-3607/posture-legs-exit-codes.txt`; the
rendered `.out` files show the PASS/FAIL rows but not the process exit
code.)

**Bare-leg FAIL rows** (from `cert-55/posture-bare-env.out`, counted with
`rg -c '\[FAIL\]'` = 10):

1. `AI_MEMORY_SECURITY_PROFILE` (unset → `standard`)
2. `asi-hard pinned knobs` — post-#2927 this row **FAILs honestly under
   a `standard` profile** (`profile=standard — asi-hard pins not in
   force; the N-knob hard floor was not evaluated`, where N is
   `pinned_knobs().len()` — **32** post-#10719, 31 post-#4199, 30 post-#3813, 28 post-#3124, 17 in the captured
   evidence below) instead of the pre-#2927 vacuous
   `N/N at floor` PASS (#2923). **Evidence note (#3033, #3113, #3168, #3201):** the
   `cert-54/` `.out` captures in §2 predate all three and render the
   `17`-knob text; the count rose to 21 when the four outer
   federation-transport gates were pinned (#3033), to 22 when the
   migration core-relation gate was pinned (#3113 — the first
   SCHEMA-INTEGRITY pin: under `asi-hard` a migration REFUSES to stamp a
   schema version whose core relations were lost, rather than warning),
   and to 25 when `AI_MEMORY_PERMISSIONS_MODE` /
   `AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR` /
   `AI_MEMORY_FED_REQUIRE_POLICY_CURRENT` were pinned (#3168 — residual
   #3033 knobs that certified deployments already refused; plain
   `asi-hard` was the hole), and to 27 when
   `AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS` and
   `AI_MEMORY_FED_CERT_PEER_BINDING` were pinned (#3201 — the unenrolled
   hatch of the already-pinned `REQUIRE_PEER_ENROLLMENT`, plus cert↔peer-id
   binding Enforce; the documented `standard` unset default stays Warn),
   and to 28 when `AI_MEMORY_UNSTAMPED_MUTATION` was pinned to `refuse`
   (#3124 — a caller-scoped mutation of an UNSTAMPED, legacy-unowned row
   is refused on every funnel of both backends; the documented `standard`
   default stays `warn`), and the doctor render is
   `pinned_knobs().len()`-driven. The `cert-55/` and `cert-3607/` recaptures (both pre-#3124)
   **measure** `27/27 at floor` on the hardened non-sqlcipher leg. The PASS/FAIL verdict per leg is unchanged (the
   row is one check regardless of the knob count).
3. `AI_MEMORY_FED_TRUST_DOMAIN` (unset)
4. `AI_MEMORY_FED_PEER_FINGERPRINTS` (unset)
5. `AI_MEMORY_FED_PEER_ATTESTATION` (unset)
6. `AI_MEMORY_FED_PEER_ATTESTATION` (no `**` allow-all glob) — the
   companion check, also FAIL when attestation is unset
7. `AI_MEMORY_ENCRYPT_AT_REST` (`env=(unset) sqlcipher_build=false`)
8. `AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE` (unset — check
   #17, the boot-refusal env self-attest added by #2918)
9. `append-only audit spine` (check #19 / #2954 — `AI_MEMORY_APPEND_ONLY`
   unset and no daemon audit signing key)
10. `R40 escalate producer` (check #20 / #2991 — no approver pubkey
    enrolled)

The other 10 of 20 are PASS on the bare leg because those knobs already
default to the certified-compliant state when unset (peer enrollment /
sig / nonce / push-namespace-scope / permissions / governance-fail-open
/ sync-trust-peer / trust-body-agent-id / plaintext-peers /
FED-RQ-03 policy-current, check #18).

**Doctor caveats (do not over-read a PASS):**

- `doctor --posture` attests the **resolved config of the process it
  runs in** (`AppConfig::load()` + that process's env, read inside
  [`run_posture`](../../src/cli/doctor.rs)). It does **not** inspect a running
  daemon. Under systemd, run it with the daemon's exact
  `EnvironmentFile`.
- **RESOLVED (#2911 items 1-2, PR #2918, 2026-08-13):** a doctor PASS
  now DOES attest the boot-gate env — check #17 FAILs whenever
  `AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE` is not armed, and
  the committed `posture-hardened-boot-refusal.out` artifact records
  the armed gate actually refusing boot on a below-floor control.
  Check #18 pins FED-RQ-03 (`AI_MEMORY_FED_REQUIRE_POLICY_CURRENT`
  not explicitly falsy) into the posture.
- **STRENGTHENED (v1.0.0 fail-open remediation):** three gates a
  certified deployment runs through now fail closed where they
  previously degraded to accept (the first as an opt-in posture, the
  other two by default). None weakens the posture; all three change
  behaviour a certified operator will observe, so they are recorded
  here rather than only in the CHANGELOG:
  1. A new OPT-IN strict admission posture,
     `AI_MEMORY_PERMISSIONS_REQUIRE_GOVERNED_NAMESPACE=1`, makes a write
     into a namespace whose governance chain resolves **no policy** a
     403 `GOVERNANCE_REFUSED` instead of an allow-on-silence. It is
     **off by default** (flipping the default would break the
     cutline-protected "ungoverned subtrees remain opt-in" ship gate and
     would refuse every write on a fresh install, since an unconfigured
     `[permissions]` block already resolves to `enforce`). A certified
     deployment — which by construction runs
     `AI_MEMORY_PERMISSIONS_MODE=enforce` (check #7) and genuinely means
     "govern everything" — **SHOULD engage it**, paired with a
     substrate-wide default policy on the `*` namespace
     (`memory_namespace_set_standard`) so no legitimate write is
     stranded. It is **not** pinned by `asi-hard` today, deliberately:
     every entry in that KNOBS table already defaults fail-closed, so
     pinning is a no-op for a compliant deployment, whereas pinning a
     default-OFF knob would change behaviour for existing `asi-hard`
     deployments and pre-empt the default-flip decision. That decision
     is tracked as **#3125**; if it lands ON, the `asi-hard` pin
     (21 → 22) becomes a no-op and should follow in lockstep.
     `ai-memory doctor` reports the posture as `require_governed_namespace`
     next to `namespaces_without_policy`.
  2. `AI_MEMORY_FED_CERT_PEER_BINDING=enforce` now refuses an mTLS
     client cert that carries **no operator binding**, and a bound cert
     presented with **no `X-Peer-Id`** (`401 peer_id_cert_unbound`).
     Both previously proceeded, which made the documented compensating
     control for the `FED_REQUIRE_SIG=0` window skippable by any holder
     of an unmapped-but-TLS-accepted cert. `warn` — the default and the
     documented rollout posture — is unchanged; populate
     `AI_MEMORY_FED_CERT_PEER_BINDING_MAP` for every peer before moving
     to `enforce`. **Precondition (not closed here):** a request that
     arrives with **no client-cert extension at all** still proceeds
     under `enforce` (`federation_receive.rs` no-extension arm) — that
     path is "the request did not land on the peer-binding mTLS
     acceptor" (plain HTTP / no binding map). This control is therefore
     only as strong as the operator's **single mTLS listener**
     precondition: do not expose a cleartext (or non-mTLS) fallback
     listener on the same mesh, or an unauthenticated client can skip
     the binding check by never presenting a cert.
  3. FED-RQ-03 no longer converts a failed local governance-policy read
     into ACCEPT. The read is retried three times (linear 10/20 ms
     backoff) and, if the gate is enabled, a persistent failure refuses
     `503 policy_read_unavailable` (retryable) instead of applying the
     push under an undeterminable policy.
- Check #10 (`AI_MEMORY_FED_PEER_FINGERPRINTS`) verifies the pin file
  *exists*; it does not parse pin lines. A garbage pin file passes
  posture. Filed as #2911 item 3 (TLS failure mode on unparseable pins
  = *unverified*). #2911 items **3-4** (pin-file parse; doctor attests
  its own process, not a running daemon) remain OPEN.

**Load-bearing finding:** the posture **requires at-rest encryption**, so the
certified enterprise-federation binary **must be sqlcipher-built**. The stock
release binary is deliberately NOT enterprise-federation-compliant.

---

## 3. §5.4(3) — Postgres + AGE + pgvector evidence (18.6 / 1.8.0 / pgvector at 0.8.6, then current, executed GREEN — run 33182767671; current pin 0.8.7)

The certified stack is **executed in-PR** by `.github/workflows/cert-postgres-age.yml`
(#2548), which BUILDS and runs the exact certified triple and hard-fails on any
version drift (the `Assert certified stack versions` step in
`.github/workflows/cert-postgres-age.yml`):

- **PostgreSQL 18.6** (`EXPECTED_PG_VERSION=18.6`, `PG_APT_VERSION=18.6-1.pgdg13+2`)
- **Apache AGE 1.8.0** — the newest released AGE for PostgreSQL 18 per
  [github.com/apache/age/releases](https://github.com/apache/age/releases)
  (`PG18/v1.8.0-rc0`, 2026-07-09) (`EXPECTED_AGE_VERSION=1.8.0`,
  `AGE_APT_VERSION=1.8.0~rc0-2.pgdg13+1`, base image
  `apache/age:release_PG18_1.7.0` with AGE upgraded to 1.8.0 via pgdg apt).
  NOTE: the project download page (age.apache.org/download) still lists 1.7.0
  as "current stable" and lags the releases page; this cert tracks the newest
  RELEASED AGE for PG18. Apache AGE tags every release `X.Y.Z-rc0` on GitHub
  (its release-vote convention), which is why the pgdg package version reads
  `1.8.0~rc0-…`; `CREATE EXTENSION age` reports `extversion = 1.8.0`.
- **pgvector 0.8.7** (`PGVECTOR_APT_VERSION=0.8.7-1.pgdg13+1`; advanced from the
  0.8.6 patch on 2026-10-23, see the dated note below — the executed-GREEN runs
  cited in this section ran on the prior 0.8.6 patch)

**Executed GREEN on the cert SHA:** run
`https://github.com/alphaonedev/ai-memory-mcp/actions/runs/31601974424`
(head `b80e7fff`, the §5.3 PR tip; tree byte-identical to `e22bc93c`)
and run `31601912912` (head `90c2a265`). The same certified-stack job
is also SUCCESS on PR #2910 (the squash that produced `580d8427`).
This answers the ruling's "executed, at certified versions, not
CI-on-16-while-certifying-18" — the workflow refuses to certify a mismatched
stack. (Those specific dated runs executed the historical **18.4 / 1.7.0 /
0.8.5** round; the CURRENT standard tier — **PG 18.6 / AGE 1.8.0 / pgvector
0.8.7** — is the tier this same workflow asserts in-PR on `release/**` from
the SSOT pins, per the STANDARD data-tier note below.)

> **Evidence status, stated plainly (2026-08-28 Wave-1 C3).** The
> then-current triple **PG 18.6 / AGE 1.8.0 / pgvector at 0.8.6** is executed GREEN:
> run [`33182767671`](https://github.com/alphaonedev/ai-memory-mcp/actions/runs/33182767671)
> (`Certified Postgres + AGE + pgvector tier (#2548)`, push of
> `release/v1.0.0` head `00dd0162`, conclusion `success`,
> 2026-08-28T14:57:36Z). The historical run IDs cited above
> (`31601974424`, `31601912912`) remain the original-cert SHA evidence
> at the superseded **18.4 / 1.7.0 / 0.8.5** round. The
> `Assert certified stack versions` step still hard-fails on pin drift.

> **pgvector pin advance from 0.8.5 to 0.8.6 (2026-08-14, honest evidence
> status).** The certified pgvector pin was advanced from `0.8.5-1.pgdg13+1`
> to `0.8.6-1.pgdg13+1` (operator-directed; the `0.8.5` pgdg `.deb` had
> drifted out of the current snapshot, and `0.8.6` is what the pgdg13 repo
> now builds). **The three GREEN runs cited above (`31601974424`,
> `31601912912`, PR #2910) certified the PRIOR pgvector pin, `0.8.5`** —
> they do NOT prove `0.8.6`. The formal in-PR `0.8.6` re-green is produced by the
> `cert-postgres-age.yml` run of the change that carries this pin advance:
> its `Assert certified stack versions` step reads the advanced
> `PGVECTOR_APT_VERSION` and hard-fails on drift, so a GREEN merge of that
> change IS the `0.8.6` build+assert evidence (fail-closed — a `0.8.6`
> resolution failure reds the job and blocks the merge). On-host
> corroboration exists ahead of that run: on 2026-08-14 the permanent
> container `ai-memory-cert-pg` built and served **PostgreSQL 18.4 + Apache
> AGE 1.7.0 + pgvector at 0.8.6** with `create_graph`, a pgvector cosine op, and a
> `sslmode=verify-full` daemon `schema-init` all functional. pgvector at **0.8.6
> was then the standard, CI-asserted pin** (`PGVECTOR_APT_VERSION` was `0.8.6-1.pgdg13+1`,
> read by the `Assert certified stack versions` step; see the STANDARD
> data-tier note below); this dated note records the historical 0.8.5→0.8.6
> pin advance.

> **pgvector advance 0.8.6 to 0.8.7 (2026-10-23, operator directive: "certified
> PostgreSQL 18.6 · Apache AGE 1.8.0 · pgvector 0.8.7 => ai-memory v1.0.0 GA
> release").** The v1.0.0 GA enterprise governance data tier is certified on
> **PostgreSQL 18.6 · Apache AGE 1.8.0 · pgvector 0.8.7**. Fleet measurement
> 2026-10-23: both nodes serve PostgreSQL 18.6 with Apache AGE 1.8.0 and
> pgvector 0.8.7 (Linux: PGDG `postgresql-18-pgvector` `0.8.7-1.pgdg24.04+1`,
> 207 databases updated with `ALTER EXTENSION vector UPDATE`; macOS: Homebrew
> pgvector 0.8.7 on `postgresql@18` 18.6_1, 39 databases updated), and
> `pg_available_extensions` reports `vector=0.8.7 age=1.8.0` on both. The
> provisioning SSOT pins and the in-PR `Assert certified stack versions` step
> now read 0.8.7, so the first GREEN `cert-postgres-age.yml` run of the change
> that carries this advance is the 0.8.7 build+assert evidence (fail-closed).
> The executed-GREEN run ids quoted elsewhere in this document ran on the prior
> 0.8.6 patch and are kept as the dated record of those rounds.
>
> **STANDARD data tier: PG 18.6 (current stable) + AGE 1.8.0 (newest released
> AGE for PG18) + pgvector at 0.8.6 (then current stable) — STANDARDIZED
> 2026-08-18 (operator directive).** **PostgreSQL 18.6 + Apache AGE 1.8.0 +
> pgvector 0.8.7 is the CURRENT certified/standard enterprise-federation data
> tier** (pgvector advanced from 0.8.6 on 2026-10-23, see the note above).
> It is the SSOT pin in `deploy/docker-1461/provision/lib.sh`
> (`EXPECTED_PG_VERSION=18.6`, `EXPECTED_AGE_VERSION=1.8.0`,
> `PGVECTOR_APT_VERSION=0.8.7-1.pgdg13+1`) and is ASSERTED IN-PR on
> `release/**` by the `Assert certified stack versions` step of
> `.github/workflows/cert-postgres-age.yml`, which reads those pins and
> hard-fails on any drift from exactly those minors — so a GREEN merge to the
> release branch IS the 18.6 / 1.8.0 / 0.8.7 build+assert evidence
> (fail-closed: a mismatched resolution reds the job and blocks the merge).
> PG 18.6 and pgvector 0.8.7 are current-stable without qualification.
> **Apache AGE 1.8.0 is the newest RELEASED AGE for PostgreSQL 18** per
> [github.com/apache/age/releases](https://github.com/apache/age/releases)
> (`PG18/v1.8.0-rc0`, 2026-07-09) — NOTE: the project download page
> (age.apache.org/download) still lists 1.7.0 as "current stable" and lags the
> releases page; this cert tracks the newest released AGE for PG18. Both PG and
> AGE are pinned pgdg apt `.deb`s — `postgresql-18` → `18.6-1.pgdg13+2` and
> `postgresql-18-age` → `1.8.0~rc0-2.pgdg13+1`. **AGE 1.8.0 is installed VIA
> pgdg APT, not source-built**: the apache/age Docker Hub image is only at
> `release_PG18_1.7.0`, but the canonical PostgreSQL apt repo already publishes
> AGE 1.8.0, so the Dockerfile keeps the 1.7.0 base image and upgrades AGE with
> the same `postgresql-18-age` pin the do-1461 NATIVE lane uses. Apache AGE
> tags every release `X.Y.Z-rc0` on GitHub (its release-vote convention),
> which is why the pgdg package version reads `1.8.0~rc0-…`; `CREATE EXTENSION
> age` reports `extversion = 1.8.0`. **On-host corroboration:** an
> `ai-memory-cert-pg` image rebuilt on this tier serves **PostgreSQL 18.6 +
> Apache AGE 1.8.0 + pgvector at 0.8.6** with `postgres --version` = 18.6, AGE
> `extversion` = 1.8.0, `create_graph`, a pgvector cosine op, the Leg-3
> verify-full TLS POS/NEG suite, and a `sslmode=verify-full` daemon
> `schema-init` all functional; the AGE-1.8.0 compatibility gate (the
> `sal,sal-postgres` AGE / kg tests against the live 18.6 / 1.8.0 container)
> passed.
>
> **History (2026-08-12 ratification round — superseded prior minor).** The
> 5-agent adversarial ratification determination of 2026-08-12 was conducted
> against the then-current **PG 18.4 / AGE 1.7.0 / pgvector at 0.8.6** minor;
> 18.6 / 1.8.0 is the current-stable successor of the SAME tier (a minor-version
> advance, not a substrate change). The GREEN `cert-postgres-age.yml` runs
> cited above (`31601974424`, `31601912912`, PR #2910) executed that historical
> **18.4 / 1.7.0 / 0.8.5** build — they are the dated record of that round, NOT
> the current tier's assertion (which is the in-PR `release/**` run of the SSOT
> pins above). A future federation-wire change still trips the §7 re-cert
> trigger and requires re-running §5.4(2)–(5) at the new SHA regardless of the
> data-tier minor.

> **Stack-evidence note (two disjoint corpora).** The certified triple
> above is **single-node CI evidence**. The only real multi-node mesh
> ever run is the 2-node DigitalOcean hive recorded in
> `docs/v1.0.0/test-campaign-2026-08-08-enterprise-cert/track-d-f-e2e-do-results.md`
> (line 25: **PostgreSQL 16 + Apache AGE 1.6.0 + pgvector 0.8.4**; later
> DO rounds in the same file are PG 16.14 / AGE 1.6.0 / pgvector 0.8.4).
> Those campaign docs are **not** the certified-stack pin; they are the
> multi-node mesh evidence, on an older triple. Campaign-doc-side
> reconciliation is tracked in
> [#2913](https://github.com/alphaonedev/ai-memory-mcp/issues/2913).

> **Data-tier transport — TLS 1.3 / mTLS, encrypted-in-transit
> (localhost-verified).** The certified data tier above (whatever the
> current PG/AGE/pgvector triple) is reached over a
> **mutually-authenticated, encrypted** connection between the ai-memory
> daemon and its PostgreSQL + AGE backing store — this is the
> ai-memory↔store DATA-TIER link, DISTINCT from the federation
> peer↔peer transport (§1 point 2, §6), and it carries no
> end-to-end-content-encryption claim (see the
> [certification scope statement](#certification-scope-statement-for-the-v100-ga-candidate-8262)).
> Live-proven this session with real `psql` / OpenSSL output:
>
> **The daemon connects `sslmode=verify-full`.** ai-memory attaches to
> the store via `--store-url postgres://…?sslmode=verify-full` and
> presents a client certificate (`CN=ai_memory`), so the session is
> mutually authenticated (mTLS-capable) and the server hostname is
> verified against the cert.
>
> **The server refuses cleartext.** `ssl=on` with a **hostssl-only**
> `pg_hba.conf`: a cleartext TCP connection is REFUSED (`no
> pg_hba.conf entry … no encryption`), never silently downgraded.
> `ssl_min_protocol_version=TLSv1.2` is the floor.
>
> **Encrypted sessions negotiate TLS 1.3.** The cipher observed is
> **`TLS_AES_256_GCM_SHA384`** (TLS 1.3). The server cert SAN covers
> `IP:127.0.0.1` + `DNS:localhost`.
>
> This is a data-tier transport-confidentiality property, not a capacity
> or a federation-confidentiality property; read it alongside §6's
> explicit NOT-COVERED boundaries.

---

## 4. §5.4(4)/(5) — negative tests + removal proof

**Adversarial negative lanes (executed):** a peer scoped `public/*` ATTEMPTS
and is REFUSED on memories (`federation_write_ns_scope_2447`), deletions
(`_delete_ns_scope_2488`), namespace-standard rebind (`_ns_meta_scope_2479`),
governance pendings (`_pending_ns_scope_2478`), checkpoint resolution
(`_checkpoint_ns_scope_2708`), catch-up pull (`g_issue_239_sync_scope`); peer
decommission keeps DLQ routing stable (`federation_stable_peer_id_2442`); pg
inbound resolution APPLIES on a Postgres receiver (`federation_1936_checkpoint_fed`,
`checkpoint_cas_2396`). Each has a `_pg` twin where applicable.

**Also in-tree (ruling §5.4(4) lanes omitted from the original §4
enumeration — they exist; they are not removal-proven by the
harness MAP):**

| Lane | Test | File | Note |
|---|---|---|---|
| links outside peer scope | [`federated_link_outside_peer_scope_refused_2711_pg`](../../tests/federation_confine_ns_scope_2711_pg.rs) | `tests/federation_confine_ns_scope_2711_pg.rs` | **pg-only**; no sqlite twin. Twin tracked in [#2912](https://github.com/alphaonedev/ai-memory-mcp/issues/2912) item 2. |
| signals outside peer scope | [`federated_signal_outside_peer_scope_refused_2711_pg`](../../tests/federation_confine_ns_scope_2711_pg.rs) | `tests/federation_confine_ns_scope_2711_pg.rs` | **pg-only**; same #2912 item 2. |
| REJECT cannot veto out-of-scope pending | [`foreign_reject_cannot_veto_out_of_scope_pending_2532`](../../tests/federation_pending_reject_ns_2532.rs) | `tests/federation_pending_reject_ns_2532.rs` | |
| anti-entropy watermark past a fully-filtered page | [`cursor_advances_when_every_row_is_out_of_scope_2441`](../../tests/federation_sync_since_watermark_2441.rs) | `tests/federation_sync_since_watermark_2441.rs` | |
| erasure replicates | `tests/federation_erasure_replication_2446.rs` (e.g. `drain_expands_sentinel_and_delivers_deletion_to_peer_2446` at `:574`) | `tests/federation_erasure_replication_2446.rs` | |

**Removal proof (§5.4.5) — `scripts/check-cert-removal-proof.sh`.** For each
cited confinement control the harness MUTATES the guard to always-allow (the
deliberately-broken control), runs its lane test, asserts **RED**, reverts,
asserts **GREEN** — mechanically proving the control is load-bearing (a passing
e2e suite alone cannot). Proven:

| Control (all `src/federation/receive_auth.rs`; symbol-anchored, since the file grows and bare line numbers rot) | Guard test (the test where this control is DECISIVE) | Broken→Restored |
|---|---|---|
| `inbound_write_namespace_authorized` (Layer 2 delegates the unscoped-peer check to the `layer2_unscoped_peer_authorized` helper) | `federation_write_ns_scope_2447::federated_write_outside_peer_scope_refused_2447` | **RED (FAILED) → GREEN (ok)** |
| `inbound_by_id_namespace_authorized` (same Layer-2 helper on the by-id delete lane) | `federation_delete_ns_scope_2488::enrolled_unscoped_federated_deletion_refused_by_default_2488` | **RED → GREEN** |
| `inbound_namespace_meta_authorized` | `federation_ns_meta_scope_2479::exploit_set_rebinds_out_of_scope_victim_standard_2479` | **RED → GREEN** |
| `require_push_namespace_scope_enabled` (Layer-2 knob) | `federation_write_ns_scope_2447::enrolled_peer_without_declared_namespaces_denied_by_default_2447` | **RED → GREEN** |
| `authorize_remote_checkpoint_resolution` (signature gate) | `federation_1936_checkpoint_fed::strict_refuses_unenrolled_resolver` | **RED → GREEN** |
| `peer_enrolled_in_allowlist` — **composite-proven, not a standalone harness row.** Its SOLE production call site is inside the `layer2_unscoped_peer_authorized` helper, which is reached from **both** `inbound_write_namespace_authorized` **and** `inbound_by_id_namespace_authorized`; mutating either of those controls to `return true` (rows 1–2 above) already bypasses this sub-check, so the harness MAP proves it compositely rather than carrying a dedicated row (see the harness NOTE in `scripts/check-cert-removal-proof.sh`). The dedicated negative-lane tests `tests/federation_peer_enrolled_2912.rs::unenrolled_peer_refused_on_{write,delete}_lane_when_scope_hatch_open_2912` (#2912 item 1 / PR #2919 — the hatch-open + header-absent shape that reaches Layer 2 rather than being masked by the earlier #1056 envelope gate) supply the executed end-to-end evidence on both lanes. The 2026-08-12 first-pass capture's masked disposition (broken→rc=0 on the then-mapped `sync_push_unknown_peer_id_refused_when_allowlist_configured_1056` lane) is retained in `removal-proof-firstpass-2026-08-12.log` as the rigor trail. | **PROVEN (composite, both lanes)** |

All cited confinement control rows turn their decisive test RED when broken and GREEN when
restored (evidence: the per-control `docs/compliance/evidence/cert-54/removal-*-{broken,restored}.out` pairs re-captured 2026-08-13, and the full-harness `removal-proof-full.log` ending `overall: PASS`).
The §5.4(5) determination rests on this **confinement subset** — the five
`receive_auth` guard fns above plus the composite-proven
`peer_enrolled_in_allowlist` (the `removal-proof-full.log` `[PROVEN]`
tally counted `peer_enrolled_in_allowlist` on both inbound lanes, giving
the `7/7 [PROVEN]` figure recorded in the cert-54 evidence bundle).
**Reaching this required correcting the control→test mapping
twice** — the harness initially CERT-RED'd three controls because their
first-mapped tests did not exercise them decisively (the namespace
check, not the enrollment/signature/Layer-2 check, was refusing), and
`peer_enrolled_in_allowlist` stayed masked until #2912 item 1 authored
the decisive hatch-open lane tests (PR #2919). That is the harness doing
its job: a control whose mutation does not turn its lane test red is not
proven load-bearing, and the certification does not accept it until the
decisive test is found. The guard test column is now the test where each
control is the SOLE decisive gate.

> **Live-harness reconciliation (a reader running the harness today sees
> MORE than the confinement subset).** `scripts/check-cert-removal-proof.sh`
> at the current release tip carries **15 control rows**, not the six
> tabulated above: the confinement subset here PLUS controls the
> forensic-audit-trail wave (`compute_signature_verdict` / L4,
> `audit_watermark_exoneration_authenticated` / L7,
> `emit_upsert_supersede_leaf_if_enabled` / #2948,
> `emit_federation_newer_wins_supersede_leaf_if_enabled` / #2954,
> `scan_file_last_watermark_db_id_scope_2955` / #2955), the
> consolidation-laundering 2x7 re-audit
> (`consolidate_confidence_floor_2935`,
> `consolidate_derived_kind_2935` / #2935), and the GA Wave-2 cluster
> (`admin_header_trust_boot_refusal` / #3065,
> `consume_execution_exemption` / #2991), and the v1.0.0 wake-plane
> REMOVABILITY row (`wake_backstop_always_armed_3472` / #3472, EPIC
> #3466 — see §6), all added AFTER the §5.4(5)
> capture. Those additions span `src/signed_events.rs`,
> `src/governance/audit.rs`, `src/storage/mod.rs`,
> `src/handlers/admin_role.rs`, `src/approvals.rs` and
> `src/wake_client/mod.rs` — so the statement
> elsewhere in this section that "the harness MAP covers only these
> `receive_auth` confinement controls" describes the **captured** map,
> not the live one. The additions are strictly-stronger (each is a
> load-bearing integrity control the harness now proves); none removes or
> weakens a certified confinement control, and the confinement subset the
> determination rested on is unchanged. The #3472 row is DIRECTIONALLY
> different from every other row and is called out so a reader does not
> mistake it for a coverage claim: it proves a control the certification
> does **not** cover is REMOVABLE — mutating
> `wake_client::WakeStream::start` so the bounded backstop poll is no
> longer armed unconditionally turns
> `tests/wake_client_3470.rs::inbox_wait_returns_on_the_bounded_backstop_with_no_hub_3470`
> RED, which is the executable form of the §6 statement that the POLL, not
> the wake hub, is the load-bearing delivery mechanism. #3472 EXECUTED
> the row on the branch tip before merging it — broken -> **RED**
> (`rc=101`, the guard test panicking on `the backstop must fire inside
> its own bound`), restored -> **GREEN** (`rc=0`, 1 passed), harness
> verdict `[PROVEN] … overall: PASS`. As with every row, the pair lands
> under the untracked `.local-runs/cert-54-evidence/`, so **no capture
> for it is committed**; a reader reproduces it with
> `scripts/check-cert-removal-proof.sh wake_backstop_always_armed_3472`.
> `docs/compliance/evidence/cert-54/` remains the 2026-08-13
> confinement-subset capture and is unchanged. Reproducing the exact `7/7` figure
> requires the cert-54 evidence bundle at the captured tree; reproducing
> "every cited control is load-bearing" requires only running the live
> harness (which will report a larger PROVEN count).

> **Evidence-chain note (F5) — CLOSED 2026-08-13.** A full-harness
> `overall: PASS` log exists for the confinement-subset control map as
> captured: `docs/compliance/evidence/cert-54/removal-proof-full.log`
> records the confinement controls PROVEN (broken→RED rc=101,
> restored→GREEN rc=0 per control), including both
> `peer_enrolled_in_allowlist` lanes, for the `7/7 [PROVEN]` figure
> cited above. The
> superseded 2026-08-12 first-pass record (ending `overall: CERT-RED`,
> pre-remap map) is retained as
> `removal-proof-firstpass-2026-08-12.log` — the rigor trail that
> forced the remap. As captured, the harness MAP covered only these
> `receive_auth` confinement controls — not the envelope/signature
> gates cited in §1; the **live** harness has since added forensic-audit
> and consolidation controls (see the live-harness reconciliation note
> above), but envelope-gate mutation proofs remain #2912 item 3 (OPEN).

---

> **Section numbering.** There is no §5 heading. Ruling §5.4(5)
> (removal proof) lives in §4 above with §5.4(4) (negative tests), so
> the next section is §6 (ruling §5.4(6) NOT COVERED). Internal
> cross-references stay stable.

---

## 6. §5.4(6) — NOT COVERED (read this before you bet on it)

This certification does **NOT** cover, and a Fortune-500 that needs any of the
following should **not** treat v1.0.0 as sufficient:

- **No end-to-end content encryption across federation.** This revision ships only slice E1 of
  [#8278](https://github.com/alphaonedev/ai-memory-mcp/issues/8278): the `0x05` scope envelope and
  the scope-key store with its hash-chained audit log and recovery escrow (`src/encryption/scope.rs`),
  with no sync path, so no `0x05` row leaves the node and every in-scope federation peer reads
  your memory content in **plaintext** (`src/encryption/mod.rs`). Federation content is not end-to-end encrypted today (mTLS transport only); the end-to-end content encryption status is stated only in the [certification scope statement](#certification-scope-statement-for-the-v100-ga-candidate-8262).
  This certification excludes the rest of #8278 (slice E2: the federation sync path, the
  `/keys/scope` key pull, withholding of `0x05` embeddings from non-readers, record signing and
  scope-key rotation).
  SQLCipher protects data at rest on each node; it does **not** protect content
  in transit-to-peer beyond the TLS/mTLS transport, and an allowlisted peer sees
  cleartext. The per-content X25519/ChaCha envelope (`AI_MEMORY_ENCRYPT_AT_REST`)
  is likewise per-node: catch-up decrypts and the receiver re-seals under its
  own key.
- **Postgres federation gaps — CLOSED at #3075.** This entry previously read
  "Postgres federation gaps": on the Postgres backend the archives / restores /
  pendings / pending_decisions / namespace_meta / namespace_meta_clears /
  checkpoints federation lanes reported `unsupported_on_postgres` rather than
  fully replicating (honest non-ack, never a silent drop). #3075 lane L-PGP
  trait-covers ALL SEVEN, each gated by the SAME `receive_auth` verdict the
  sqlite receiver runs — #2479 Amendment E; the #2447 by-id STORED-namespace
  confinement; the #1848 / G30 forget-tombstone refusal on restore; the
  FED-RQ-01 #1936 / #125 resolver-key attestation with the #2708
  claimed-AND-stored confinement, the L5 reserved-anchor refusal and
  first-resolution-wins (the receiver NEVER re-signs); and the #2529 / #1920 /
  #2478 / #2532 / #2720 governance-queue chain. The §7 separation-of-duties
  statement below is therefore **strengthened**, not weakened: the
  commit-checkpoint freeze anchor it rests on now replicates to a Postgres peer
  instead of stopping at it. The `unsupported_on_postgres` field is retained and
  reports 0, so a future un-migrated subcollection must still disclose itself
  rather than being silently dropped. The sqlite/MCP-native path is complete on
  every lane.
- **Scale envelope — ARCHITECTED, not MEASURED.** ~1000 agents, ≤ 50 peers
  per block — **not 1M**. PEER dimension MEASURED (#2921 bench,
  `docs/bench/capacity-envelope-2921.md`): full mesh converged at
  N = 2..50 peers single-host (convergence 6.1 s at N=2 → 256.6 s at
  N=50 — the ceiling made visible); largest CROSS-HOST measured
  federation = **2 nodes**; the AGENT figure remains a derived,
  unmeasured ceiling
  ([#2438](https://github.com/alphaonedev/ai-memory-mcp/issues/2438), the
  scope reset, is closed). This is
  a trust-boundary certification within that architected envelope, **not** a
  validated-capacity claim. **Push / store / recall throughput is NOT
  PUBLISHED** — `docs/enterprise-deployment.md` §11.1 ("Sustained
  throughput") — as of #2929 (2026-08-13) three of those cells
  (`memory_store` / `memory_recall` / `/sync/push`) now carry
  re-runnable, host-cited producers; the remaining eleven ops/s cells
  stay NOT PUBLISHED. The section retired the original blanket table because an
  unproduced number is not data (`:1504-1536`). This document carries
  **no** throughput figure forward.
- **No distributed consensus coordinator;** no cross-tier consistent snapshot.
- **Multi-hop propagation** of third-party content requires the **origin
  author's key enrolled at each hop** (TOFU key distribution deferred to v1.x).
- **Header-asserted identity is NOT a per-agent binding.**
  `AI_MEMORY_ADMIN_HEADER_TRUST=1` is certified ONLY behind a **single**-
  fingerprint mTLS proxy with operator-held cert custody (§1 callout); it does
  **not** defend a stolen/over-broad proxy cert, and the full per-agent cert →
  `X-Agent-Id` enrollment lane (`agent_api_keys`) is **deferred**
  ([#2044](https://github.com/alphaonedev/ai-memory-mcp/issues/2044)). A
  multi-fingerprint allowlist that needs distinct per-agent identities must use
  `AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY=enforce` with enrolled agent keys,
  not header-trust.
- **Hive/T8 is a pilot**, not a certified production topology.
- **Reproducible builds are not claimed.**
- **No runtime equivocation detection/eviction.** Only the
  proof-format ships. Runtime detection/eviction of an equivocating
  peer is **v1.x-deferred**
  ([#2002](https://github.com/alphaonedev/ai-memory-mcp/issues/2002)).
- **The wake plane is TRANSPORT-ONLY, and this certification does not
  extend to it.** v1.0.0 ships a same-host agent wake plane (EPIC
  [#3466](https://github.com/alphaonedev/ai-memory-mcp/issues/3466);
  `src/inbox_wake.rs`, `src/wake_sink/`, `src/wake_hub/`,
  `src/wake_client/`; `docs/wake-hub.md`). It federates **nothing**: it is
  reachable only over a mode-`0600` Unix-domain socket on ONE host, never
  between peers, and no `/sync/push` verdict, no `receive_auth` control and
  no envelope or signature gate cited in §1-§4 consults it. Three properties
  keep this document's claims true without extending them to it, and each is
  recorded here as a LIMIT, not a guarantee. (a) **Content-free** — a wake
  frame carries exactly `{inbox_row_id, namespace, sender, digest,
  seq_high_watermark}` (`wake_sink::wake_meta_for`), with no body and no
  title field on the bus frame or on the wire, so a hub process observes no
  memory content and the plaintext-to-peer exposure disclosed in the first
  entry of this section is UNCHANGED by it. (b) **Loss degrades LATENCY
  only** — the ai-memory inbox row is committed BEFORE any hint is minted
  and remains the durable truth; every bound in the plane may drop a hint,
  and a normative `<= 60 s` backstop inbox poll
  (`wake_sink::BACKSTOP_POLL_MAX`) is always armed, hub or no hub, so a hub
  that is slow, full, absent or deleted costs wake latency and a counter,
  never a committed notify and never a row. (c) **NOT covered, concretely**
  — no wake-latency SLO, no delivery / ordering / at-least-once guarantee
  for a hint, no MEASURED hub scale envelope (its bounds are architected per
  the EPIC, exactly like the agent dimension in the scale-envelope entry
  above), and no authority derived from a hint: what a woken recipient may
  read is decided by the ordinary inbox read it then performs, not by the
  wake. The hub is **provably removable**, mechanically rather than by
  assertion: `scripts/check-cert-removal-proof.sh` carries the
  `wake_backstop_always_armed_3472` row (§4), which disarms the
  always-armed backstop in `wake_client::WakeStream::start` and asserts the
  no-hub lane test turns RED — the POLL, not the hub, is the load-bearing
  delivery mechanism. Deleting the wake plane outright would cost wake
  latency and no correctness property this document certifies.

---

## 7. §5.4(7) — disconfirmation clause + expiry + signer + re-cert trigger

**This certification is falsifiable. It is void the moment any of the following
is observed:**

1. **Any inbound federated write, delete, governance-rebind, or checkpoint
   resolution landing OUTSIDE the sending peer's declared `PeerScope`** voids
   this certification.
   *Log line that would show it:* a persisted row whose `namespace` is outside
   the sending peer's `allowed_namespaces` with no matching refusal in the
   `receive_auth` trace (`ATTESTATION_TRACE_TARGET` =
   `"federation::attestation"`, defined in
   [`ATTESTATION_TRACE_TARGET`](../../src/handlers/federation_receive.rs)),
   i.e. an applied write with no `namespace_probe_unresolvable`
   (`src/federation/receive_auth.rs::CAUSE_NAMESPACE_PROBE_UNRESOLVABLE`)
   / refusal counterpart.
2. **`ai-memory doctor --posture enterprise-federation` exits 0 on a process
   that is NOT in the hardened+sqlcipher configuration** (a false-green posture)
   voids it.
   *Observable:* [`run_posture`](../../src/cli/doctor.rs) returns `2` on any
   FAIL and prints `overall: FAIL`. A false-green is exit 0 + `overall: PASS`
   on a process that is not the hardened+sqlcipher configuration.
3. **Any control in `scripts/check-cert-removal-proof.sh` failing its removal
   proof** (mutation does not turn the lane test RED) voids it — the control is
   not load-bearing.
   *Observable:* the harness prints `[CERT-RED] control NOT proven
   load-bearing` and ends `overall: CERT-RED` (see the retained
   first-pass
   `docs/compliance/evidence/cert-54/removal-proof-firstpass-2026-08-12.log`;
   the current full-map run ends `overall: PASS` in
   `removal-proof-full.log`).
4. **`cert-postgres-age.yml` certifying a stack that is NOT the pins the
   `Assert certified stack versions` step reads from
   `deploy/docker-1461/provision/lib.sh`** (a drift that step should have
   caught) voids it. The current standard pins are
   **PG 18.6 / AGE 1.8.0 / pgvector 0.8.7** (`EXPECTED_PG_VERSION=18.6`,
   `EXPECTED_AGE_VERSION=1.8.0`, `PGVECTOR_APT_VERSION=0.8.7-1.pgdg13+1`),
   standardized 2026-08-18 (pgvector advanced to 0.8.7 on 2026-10-23) and asserted in-PR on `release/**` by that step;
   the 2026-08-12 ratification round was against the prior, now-superseded
   **PG 18.4 / AGE 1.7.0 / pgvector at 0.8.6** minor (recorded as history in the
   §3 STANDARD data-tier note). The disconfirmation trigger tracks the pins
   the step actually asserts — currently 18.6 / 1.8.0 / 0.8.7.
   *Observable:* that step (the `Assert certified stack versions` step in
   `.github/workflows/cert-postgres-age.yml`) hard-fails the job on any
   mismatch against those pins.

**Expiry / re-cert trigger.** This certification binds to the SHA in the
top bind-header line at the head of this document (historical mint `e22bc93c`;
the re-issue chain is recorded in the "Status at …" sections below — the
SHA is deliberately NOT restated here, because a restated bind drifted six
re-issues behind the head line before #3966 caught it, and the gate's
anchored regex can only police the head line) and
**expires on any change to the federation wire path (`src/federation/**`,
`src/handlers/federation_receive.rs`, `src/handlers/federation_signing_check.rs`)
or the `AI_MEMORY_FED_*` env surface.** Any such change requires re-running
§5.4(2)–(5) and re-issuing this document against the new SHA. The
**mechanized reading of the env-surface trigger is the set of
`AI_MEMORY_FED_*` identifier NAMES declared in `src/`** — an add, remove,
or rename trips the gate; a semantics-only change to an EXISTING knob
outside the watched paths does not trip the mechanized gate and is
covered by review plus the posture/removal proofs, not by CI. (Mechanized
as Task C / [**#2915**](https://github.com/alphaonedev/ai-memory-mcp/pull/2915),
merged 2026-08-13: the `cert-expiry-gate` job in
`.github/workflows/c8-precheck.yml` runs `scripts/check_cert_expiry.py`
(ported from `check-cert-expiry.sh` by #6137) on every PR diff — a watched-surface change without a same-change edit
to this document goes RED. Since [**#3556**](https://github.com/alphaonedev/ai-memory-mcp/issues/3556)
(2026-09-21) the gate also READS this banner: a same-change edit satisfies
it only if the STATUS line or the Binds-to line changed (an incidental
prose edit is not a re-issue), and a banner that says LIVE bound to a SHA
with §7-watched drift between that SHA and HEAD goes RED on every PR until
the document is re-issued at HEAD or its STATUS is set to VOID/EXPIRED —
the one-line remedy the failure names. Its reported context is declared in
`scripts/qc-allowlists/required-contexts-release.txt`; until the
operator-gated branch-protection API call adds it to the live required
set, the gate is a red check, not a merge block.)

**Re-cert trigger — FIRED (12 §7-watched federation-wire files changed
`ab6f2175` → `f32c18dad`) and DISCHARGED by re-issue (`f32c18dad`,
2026-09-21).** Between the prior bind `ab6f2175` (2026-09-12 #3607) and the
v1.0.0 promotion tip `f32c18dad`, **twelve** files under the §7 watched
paths changed (2498 insertions / 317 deletions): `src/federation/applied_wake.rs`,
`freshness.rs`, `peer_tasks.rs` (all new), `identity/issuer.rs`, `mod.rs`,
`peer.rs`, `peer_posture.rs`, `push_dlq.rs`, `receive.rs`, `sync.rs`, plus
`src/handlers/federation_receive.rs` and `src/handlers/federation_signing_check.rs`.
The `AI_MEMORY_FED_*` identifier NAME set is **UNCHANGED** across the range
(a code-only change; the mechanized env-surface trigger did not fire). Per
this clause the drift EXPIRED the certification for the changed wire surface,
which the top-of-document STATUS did not reflect; this record DISCHARGES it by
re-running §5.4(2)–(5) at `f32c18dad` and re-binding STATUS/Binds-to to that
SHA. The posture is strictly no weaker than at `ab6f2175` — the FAIL/PASS
counts match exactly.

*Posture legs (22 checks, release builds of `f32c18dad`; reproducible with
`scripts/recapture-cert-f32c-posture.sh`; captures in
`docs/compliance/evidence/cert-f32c18dad/`).* Bare: exit 2, 12 PASS / 10 FAIL.
Hardened non-sqlcipher, boot gate not armed: exit 2, 20 / 2. Hardened
non-sqlcipher, boot gate ARMED: exit 1, refuses to boot. Certified
configuration (sqlcipher, encrypt-at-rest, boot gate,
`AI_MEMORY_DB_SYNCHRONOUS=FULL`, operator key pair): **exit 0, 22 PASS /
0 FAIL**. The four exit statuses **2 / 2 / 1 / 0** are recorded in
`cert-f32c18dad/posture-legs-exit-codes.txt`.

*§5.4(4)/(7) acceptance battery (exact `test result:` lines; zero `FAILED`;
captured 2026-09-21 at `f32c18dad`, default features; the live-pg lanes are
cited from CI below).*

| Invocation | Exact `test result:` line |
|---|---|
| default `--test boot_fail_closed_config_3166` | `ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.93s` |
| default `--test doctor_posture_exit_code_3003` | `ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.06s` |
| default `--test doctor_synchronous_posture_3553` | `ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.67s` |
| default `--test federation_catchup_posture_3582` | `ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 20.79s` |
| default `--test federation_namespace_gate_3582` | `ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s` |
| default `--test federation_peer_posture_3582` | `ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.82s` |
| default `--test federation_write_ns_scope_2447` | `ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.59s` |
| default `--test posture_control15_pg_resolution_3106` | `ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.26s` |
| default `--lib enterprise_federation_posture` (own invocation) | `ok. 38 passed; 0 failed; 0 ignored; 0 measured; 8645 filtered out; finished in 0.30s` |
| default `--lib federation::peer_posture` (own invocation) | `ok. 5 passed; 0 failed; 0 ignored; 0 measured; 8678 filtered out; finished in 0.01s` |
| default `--lib cli::backup::tests` (own invocation) | `ok. 81 passed; 0 failed; 0 ignored; 0 measured; 8602 filtered out; finished in 44.61s` |

The lib slice was run as **three separate** `cargo test --lib <filter>`
invocations, one filter each. A single invocation with three positional
filters is REFUSED by cargo (`error: unexpected argument`) before any test
runs — a vacuous leg that certifies nothing and must never be cited.

*§5.4(3) Postgres + AGE + pgvector, and the live-pg §5.4(4) negative lanes:
executed GREEN in CI on `f32c18dad`.* `Certified pg+AGE cells (live PG 18.6 +
AGE 1.8.0 + pgvector
0.8.6)` — run
[`35544846676`](https://github.com/alphaonedev/ai-memory-mcp/actions/runs/35544846676)
(success). `Check (linux-fed,enterprise-fed)` + `Check (macos-fed,enterprise-fed)`
— the federation namespace-scope negative lanes on both backends — run
[`35544846618`](https://github.com/alphaonedev/ai-memory-mcp/actions/runs/35544846618)
(success).

*§5.4(5) removal proof (`scripts/check-cert-removal-proof.sh`, bare full
harness at `f32c18dad`): `overall: PASS` — all **15** controls broken → RED
(rc=101) / restored → GREEN (rc=0), each shown load-bearing.*

**Re-cert trigger — FIRED, pending re-affirmation (PR #2946, L5
reserved-anchor refusal).** The federation-wire surface changed:
`src/federation/receive_auth.rs` (the new pure predicate
`inbound_checkpoint_kind_authorized` + the completed
`RESERVED_SUBSTRATE_CONDITION_TYPES` / `RESERVED_SUBSTRATE_NAMESPACES`
SSOTs) and `src/handlers/federation_receive.rs` (the
`RefusedReservedKind` skip arm), plus
`src/checkpoints/mod.rs::apply_inbound_resolution` (the by-id stored-kind
probe + reserved-anchor gate). The change is **additive
security-hardening**: it REFUSES an inbound `/sync/push` that would land a
substrate-reserved checkpoint anchor (audit-head witness, governance
verdict/enforcement, peer-head entanglement, re-anchor; NOT the
legitimately-federated epoch-advance freeze anchor),
closing the L5 audit-signal-poisoning vector by which a wire-reachable
remote peer with no host access could steer this node's witness verdict.
It adds **NO new `AI_MEMORY_FED_*` identifier** and REMOVES **no**
certified control (the removal-proof set is unchanged; two new
removal-proof rows for the added predicate + by-id probe are proposed for
`scripts/check-cert-removal-proof.sh` and activate with the PR-0 harness
generalization). **This PR does NOT re-mint the certification:** re-running
§5.4(2)–(5) at the new SHA and re-affirming this document against it is the
operator/reviewer gate. Until that re-affirmation lands, treat the
certification as EXPIRED per this clause for the changed wire surface — the
posture is strictly STRONGER, never weaker, than at `e22bc93c`.

**Re-cert trigger — FIRED, pending re-affirmation (PR #2968, #2966
observable quarantine).** The federation-wire surface changed:
`src/handlers/federation_receive.rs::maybe_quarantine_unattributed` now
emits a Prometheus counter (`ai_memory_fed_quarantined_unattributed_total`,
registered in `src/metrics.rs`) plus one `tracing::warn!` per quarantined
row (target `federation.quarantine.unattributed`) whenever the route-IN
provenance gate
quarantines an unattributed inbound relayed memory. The change is
**purely additive OBSERVABILITY** closing the #2444 silent-hide
anti-pattern (the quarantine used to emit nothing while `/sync/push`
returned 200): it does NOT change the wire, the schema, the quarantine
predicate, or any security posture — behavior is **byte-identical when the
knob (`AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED`) is off, which is the
default**, and the counter/WARN fire only on an actual quarantine. It adds
**NO new `AI_MEMORY_FED_*` identifier** and REMOVES **no** certified
control (the removal-proof set is unchanged). **This PR does NOT re-mint
the certification:** re-running §5.4(2)–(5) at the new SHA and re-affirming
this document against it is the operator/reviewer gate. Until that
re-affirmation lands, treat the certification as EXPIRED per this clause
for the changed wire surface — the posture is UNCHANGED from `e22bc93c`
except that a formerly-silent quarantine is now operator-visible (strictly
MORE observable, never weaker).

**Re-cert trigger — FIRED, pending re-affirmation (PR #2979, #2975
inventory `require_sig` tri-state).** The §7-watched federation surface
changed: `src/federation/identity/inventory.rs` (`EnforcementSpec`) and
`src/federation/identity/reconcile.rs` (the Phase-4 declarative
reconciler planner). The change is **planner/config-plane ONLY — no
wire, no schema, no runtime-gate change**: `reconcile()` /
`ReconcileAction` have ZERO production callers (Phase-4 scaffolding), so
no shipped execution path changes behavior; the runtime signing gate
(`AI_MEMORY_FED_REQUIRE_SIG`, env #29) and every receive-path check are
byte-identical. What changed is the declarative contract:
`EnforcementSpec::require_sig` became a tri-state `Option<bool>` so an
inventory that OMITS the field can no longer plan
`DisableStrictEnforcement` against the fail-closed runtime default (the
#2975 footgun — a deleted line silently downgrading the certified
posture); an explicit downgrade now requires a two-key turn
(`require_sig: false` + non-empty `disable_reason`, enforced at
inventory load), and unmanaged-permissive drift surfaces as a non-action
`ReconcileAdvisory`. It adds **NO new `AI_MEMORY_FED_*` identifier**
(the existing env #29 mapping is unchanged) and REMOVES **no** certified
control (the removal-proof set is unchanged; the cert gate's checks
reference none of the changed symbols). Ratified by a 5-agent T3
adversarial vote (4–1, recorded on #2975). **This PR does NOT re-mint
the certification:** re-running §5.4(2)–(5) at the new SHA and
re-affirming this document against it is the operator/reviewer gate.
Until that re-affirmation lands, treat the certification as EXPIRED per
this clause for the changed surface — the posture is strictly STRONGER,
never weaker, than at `e22bc93c` (a silent-downgrade path in the
declarative operator flow was closed).

**Re-cert trigger — FIRED, pending re-affirmation (PR #3212, #3140
bounded test HTTP client).** The §7-watched path
`src/federation/receive.rs` changed. The delta is **test-only**: the
`issue_1928_tests` hostile-peer probes replaced unbounded
`reqwest::Client::new()` with a 10 s / 5 s `timeout` /
`connect_timeout` builder (`bounded_test_client`). Production receive
code, the `/sync/*` wire, the schema, and every `AI_MEMORY_FED_*`
identifier are **byte-identical**. It REMOVES **no** certified control
(the removal-proof set is unchanged). The change exists so a HOSTILE
peer that accepts the TCP connection and then stalls cannot park the
test forever — the posture those tests exist to prove we survive.
**This PR does NOT re-mint the certification:** re-running
§5.4(2)–(5) at the new SHA and re-affirming this document against it
is the operator/reviewer gate. Until that re-affirmation lands, treat
the certification as EXPIRED per this clause for the changed path —
the shipped federation posture is UNCHANGED from `e22bc93c`.

**Re-cert trigger — FIRED; certification VOID pending re-validation and
re-issue ([#3502](https://github.com/alphaonedev/ai-memory-mcp/issues/3502),
2026-09-05, branch `hotfix/3502-v97-acceptance-and-attest-parity`, wire-path
commit `7e8f96bef9c4ccd48aee7f8552fe9e7a9f327ceb`, this record its second
commit).** This is the §7 expiry record the top-of-document **STATUS —
VOID / EXPIRED as of 2026-09-05** banner points at.

*Watched federation-wire paths changed (all three):*

| Path | What changed |
|---|---|
| `src/federation/receive_auth.rs` | `+1` public const — the observability-only cause token `CAUSE_NO_ELIGIBLE_KEY_AT_CREATED_AT` (`"no_eligible_key_at_created_at"`). No predicate, no gate, no env knob. |
| `src/handlers/federation_receive.rs` | The `/sync/push` (sqlite) refusal arm now records each refused item and returns it; its three hand-copied `tracing::warn!` arms move into one shared reporter + a pure classifier. `attestation_rejections` added to the 200 and 429 response envelopes. |
| `src/handlers/federation_signing_check.rs` | The postgres twin calls that same shared reporter and returns the same array on its 200 and 429 envelopes. Its local WARN cascade is deleted, not re-implemented. |

*Reason, stated in the terms this clause cares about.* Per-item attestation
refusals are now surfaced on `/sync/push`, plus one new cause token
`no_eligible_key_at_created_at`. **No protocol or authorization semantics
changed.** Concretely: the set of inbound rows ACCEPTED and the set REFUSED are
identical to the certified behaviour; no `AI_MEMORY_FED_*` identifier was added,
removed or renamed (so the mechanized env-surface trigger did not fire — the
PATH watch did); no schema rung was cut (still v97); no §7.1 `PeerScope`
confinement, peer attestation, per-write signature verification, or quarantine
control was removed, relaxed, or made conditional; and the #3464
timestamp-eligible key resolver
(`storage::pubkey_history::agent_pubkey_for_attestation_at`) is retained
EXACTLY as certified — #3502 examined it and re-affirmed it rather than
loosening it to `updated_at` / receive-time / current-key, which would have
granted a freshly bound key retroactive authority over older signed envelopes.
What changed is that a refusal which was previously visible only in the
receiver's journal is now also in the response the pushing peer reads, so a
partially applied batch can no longer be acknowledged as a clean success. The
posture is strictly MORE observable than at `e22bc93c`, never weaker — the same
disposition as the #2968 observability amendment above.

*Disposition.* **This change does NOT re-mint the certification and does not
approve its own control.** Re-running §5.4(2)–(5) on the certified tier and
re-issuing this document against the new SHA is a Conductor task, tracked by
[**#3501**](https://github.com/alphaonedev/ai-memory-mcp/issues/3501). Until
#3501 lands that re-issue, this certification is **VOID** and must not be cited
as live. The historical bind remains `e22bc93c`.

**Re-cert trigger — FIRED; certification ALREADY VOID (see the #3502 record
above). Test-only touch
([#3521](https://github.com/alphaonedev/ai-memory-mcp/issues/3521), PR #3524,
per-module coverage floors).** Two §7-watched paths changed:
`src/federation/receive.rs` and `src/handlers/federation_signing_check.rs`.
The delta on both is **`#[cfg(test)]` ONLY**:

| Path | What changed |
|---|---|
| `src/federation/receive.rs` | A new `cov_catchup_helpers_3521` test module: pins the `/sync/since` catch-up URL builder (the cursor is carried exactly once, percent-encoded), the stored-namespace probe's "no live row is `Ok(None)`, never a watermark-halting `Err`" contract, and the transient `sync_state_observe` WARN. |
| `src/handlers/federation_signing_check.rs` | Four cases added to the existing `fed_p2d_credential_resolution_tests` module: a malformed `X-Memory-Cred` leaf, a malformed chain header, a credential from an issuer the bundle does not trust, and the identity binding that refuses a credential whose subject does not match the claimed `X-Peer-Id`. |

*Reason, stated in the terms this clause cares about.* **No production line was
added, removed or changed on either path.** The shipped `/sync/*` wire, the
receive-path authorization semantics, the schema, and every `AI_MEMORY_FED_*`
identifier are **byte-identical** (the mechanized env-surface trigger did not
fire — the PATH watch did). No certified control was removed, relaxed or made
conditional; the removal-proof set is unchanged. The change only makes existing
refusals FALSIFIABLE: before it, the credential-binding refusals and the
catch-up cursor contract had no test, so a regression that widened them would
have merged green. Sibling coverage added in the same PR sits in `tests/` and
touches no `src/federation/**` file: the nonce-freshness enforcement on both
`/sync/push` and `/sync/since` (`tests/cov_fupb_fed_signing.rs`) and the
refusing-backend `/sync/push` accounting (`tests/cov_sal_refusal_arms_3521.rs`).

*Disposition.* **This change does NOT re-mint the certification** and makes no
claim about its status: the certification is already **VOID** per the #3502
record above, and re-running §5.4(2)–(5) and re-issuing against a new SHA
remains the Conductor task tracked by
[**#3501**](https://github.com/alphaonedev/ai-memory-mcp/issues/3501). The
shipped federation posture is UNCHANGED from `e22bc93c`; only its test
coverage is stronger. The historical bind remains `e22bc93c`.

**Re-cert trigger — FIRED; certification remains VOID (#3582, 2026-09-10).**
The candidate based on `e34ee46caf0c7db8aff48b2768673918b8a79a85` changes
`src/federation/receive_auth.rs`, `src/federation/receive.rs`,
`src/federation/mod.rs`, `src/federation/peer_attestation.rs`,
`src/handlers/federation_receive.rs`,
`src/handlers/federation_signing_check.rs` and adds
`src/federation/peer_posture.rs`. These are §7-watched paths.

The absent-allowlist early return formerly admitted inbound writes before
consulting the default-on namespace requirement. The shared write/by-id/
metadata gates now refuse that case on SQLite and PostgreSQL; only
Standard's existing explicit require-scope `0` opt-out retains legacy
namespace acceptance. Configured-map enrollment and declared scopes remain
enforced. `asi-hard` additionally refuses boot when explicit peers are configured
without an authorization map, when that map is malformed, or when explicit
federation bindings cannot be read. Standard warns. Valid `{}` permits boot
while denying all peers. Shared identity key enrollment or its read errors
only warn in both postures. Doctor remains runnable; capabilities v2/v3
reports the completed daemon boot evaluation. No new environment knob,
schema rung, fixed posture pin or certified permission bypass is introduced.

Focused denied/allowed persisted-state and boot/doctor tests are recorded on
[#3582](https://github.com/alphaonedev/ai-memory-mcp/issues/3582), including
native PostgreSQL matrices. These are implementation evidence, **not a
certification re-issue or a claim that the full candidate gate has passed**.
The author does not approve this control. Re-running §5.4(2)–(5) and issuing
the certification against a reviewed SHA remains the Conductor's
[#3501](https://github.com/alphaonedev/ai-memory-mcp/issues/3501) task. The
historical bind stays `e22bc93c`; the VOID banner stays in force.

**Re-cert trigger — DISCHARGED by re-issue (#3595, 2026-09-11).**
[#3595](https://github.com/alphaonedev/ai-memory-mcp/issues/3595) re-ran the
cert §7 acceptance under the #3582 contract on **both** backends and
re-issues this document against `ad60beadf602823c4451ff82067f62091aba9a04`
(`origin/chain/next` at lane start: Merge #3593 on Merge #3582). The top
STATUS banner is **LIVE**. The #3502 and #3582 VOID records above stay as
the firing ledger; they are not current claims.

*Behaviour change (#3582, now certified).* A node without
`AI_MEMORY_FED_PEER_ATTESTATION` refuses inbound federated namespace writes
and catchup pulls by default (SQLite and PostgreSQL: write / by-id /
pending / checkpoint / catchup / archive-restore / namespace-meta).
Configured-map enrollment and declared nonempty scopes stay enforced.
`asi-hard` refuses boot when explicit federation peers are configured
without a usable allowlist, when that map is malformed, or when explicit
federation bindings cannot be read; Standard warns. A valid `{}` permits
boot while denying all peers. Shared identity-key enrollment (or a read
error of that directory) only warns in both postures — key enrollment is
identity, not namespace permission. Doctor remains runnable;
capabilities v2/v3 carry the last completed in-process boot snapshot
(`federation_security`: enum observations only — `present` / `absent` /
`unobservable`, verdicts `allowed` / `warning` / `refused` / … — no peer
IDs, paths, or key material). v1 is unchanged. No new environment knob
and no schema rung. The §5.4(2) four-leg 20-check `cert-55/` bundle is
**unchanged** as the posture-leg evidence of record (`ENTERPRISE_FEDERATION_CHECK_COUNT`
stays 20); #3582 did not add or remove a posture-check row.

*Operator upgrade note.* Set `AI_MEMORY_FED_PEER_ATTESTATION` (per-peer
`allowed_namespaces`) **before** upgrading a federated node to this SHA.
Without it, replication that used to land under an absent map is now
refused. Standard-only legacy opt-out:
`AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE=0`. `asi-hard` refuses that
override.

*Evidence (exact `test result:` lines; zero `skip:`; zero `FAILED`).*
Captured 2026-09-11T02:04:09Z–02:09:51Z on f1; live pg db
`ai_memory_grok_cert`; raw named-test listing in
`docs/compliance/evidence/cert-3595/`. Cargo `--no-fail-fast`.

| Invocation | Exact `test result:` line |
|---|---|
| default `--test doctor_posture_exit_code_3003` | `ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.00s` |
| default `--test federation_catchup_posture_3582` | `ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 20.43s` |
| default `--test federation_namespace_gate_3582` | `ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s` |
| default `--test federation_peer_posture_3582` | `ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.20s` |
| default `--test federation_write_ns_scope_2447` | `ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.77s` |
| default `--lib enterprise_federation_posture` | `ok. 36 passed; 0 failed; 0 ignored; 0 measured; 8281 filtered out; finished in 0.06s` |
| default `--lib federation::peer_posture` | `ok. 5 passed; 0 failed; 0 ignored; 0 measured; 8312 filtered out; finished in 0.02s` |
| salpg `--test doctor_posture_exit_code_3003` | `ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.84s` |
| salpg `--test federation_catchup_posture_3582` | `ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 41.55s` |
| salpg `--test federation_namespace_gate_3582` | `ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s` |
| salpg `--test federation_peer_posture_3582` | `ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.15s` |
| salpg `--test federation_write_ns_scope_2447` | `ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.40s` |
| salpg `--test federation_write_ns_scope_2447_pg` | `ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.18s` |
| salpg `--lib enterprise_federation_posture` | `ok. 36 passed; 0 failed; 0 ignored; 0 measured; 8894 filtered out; finished in 0.06s` |
| salpg `--lib federation::peer_posture` | `ok. 5 passed; 0 failed; 0 ignored; 0 measured; 8925 filtered out; finished in 0.03s` |

Acceptance names that map onto the issue's §7 battery:

- `AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE=1` boot on asi-hard with a valid scoped allowlist → `scoped_allowlist_clears_peer_gate_but_preserves_other_boot_gates_3582`
- signed + nonce'd push accepted only inside declared scope, refused outside → `federated_write_outside_peer_scope_refused_2447` + `_pg` twin; `no_allowlist_write_posture_matrix_3582` + `_pg`
- `{}` deny-all → `empty_declaration_allows_boot_but_invalid_config_obeys_posture_3582`
- catchup posture preserving rows + cursor → `sqlite_catchup_posture_preserves_rows_and_cursor_3582` + `postgres_catchup_posture_preserves_rows_and_cursor_3582`
- doctor/capabilities snapshot content-free → `capabilities_preserve_daemon_argv_evaluation_in_v2_and_v3_3582` (v2/v3 `federation_security` is enum observations only; v1 omits the field) + `doctor_posture_exits_two_on_fail_even_when_boot_gate_armed`

No product bytes were changed in this lane. No defects were filed.

**Named signer.** The determination at `580d8427` is a **GitHub
squash-merge** of PR #2910, committed by `GitHub` on behalf of the
operator account (`alphaonedev`). GitHub signature verification is
`verified=true` / `reason=valid`. Local `git log --format='%G?'` on
that SHA reports `E` against GitHub's web-flow key `B5690EEEBB952194`
— expected for a squash-merge; the Commit-signing posture gate
(#2486) is green on the PR because GitHub's verification, not a
local enrolled-identity signature, is what that merge carries. **The
web-flow-verified merge by the operator account is the signature of
record for the original landing.** A detached enrolled-identity
signature over this document is future mint hardening, not a present
claim. **Merge/tag authority remains the operator (`alphaonedev`)** —
this document does not self-authorize a tag cut.

**Re-cert trigger — FIRED by #3549 (identity resolver + postgres visibility
funnel inside the standard §5 watch set) and DISCHARGED by re-issue (#3607,
2026-09-11).** After the #3595 re-issue, #3549 (`src/identity/authority.rs`,
`src/identity/mod.rs`, `src/store/postgres.rs`), #3553 (posture check #21,
`PRAGMA synchronous`) and #3199 (posture check #22, backup-manifest signing)
landed inside the watched surface; the cert-expiry ancestor check (#3556)
correctly reports the `ad60bead` bind as drifted. [#3607](https://github.com/alphaonedev/ai-memory-mcp/issues/3607)
re-ran the §7 acceptance on **both** backends at the published tip
`b048311595caa94db435c3dd9b59b02ea4b765f2` (`origin/release/v1.0.0`), re-measured the
§5.4(2) four-leg posture bundle at **22 checks** (`cert-3607/`, see the §2
evidence note), and re-issues this document against that SHA. The top
STATUS banner is **LIVE**; the #3502, #3582 and #3595 records above stay as
the firing ledger.

*Evidence (exact `test result:` lines; zero `skip:`; zero `FAILED`).*
Captured 2026-09-11T20:00Z–20:45Z on the Linux gate host; throwaway live pg
database created for the run; raw named-test listing and the posture
captures in `docs/compliance/evidence/cert-3607/`. Cargo `--no-fail-fast`.

| Invocation | Exact `test result:` line |
|---|---|
| default `--test boot_fail_closed_config_3166` | `ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 3.22s` |
| default `--test doctor_posture_exit_code_3003` | `ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s` |
| default `--test doctor_synchronous_posture_3553` | `ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.14s` |
| default `--test federation_catchup_posture_3582` | `ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 20.81s` |
| default `--test federation_namespace_gate_3582` | `ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s` |
| default `--test federation_peer_posture_3582` | `ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.52s` |
| default `--test federation_write_ns_scope_2447` | `ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.25s` |
| default `--test posture_control15_pg_resolution_3106` | `ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.24s` |
| default `--lib enterprise_federation_posture federation::peer_posture cli::backup::tests` | `ok. 124 passed; 0 failed; 0 ignored; 0 measured; 8259 filtered out; finished in 42.68s` |
| sal,sal-postgres (live pg) — the same eight suites | `15 / 2 / 3 / 2 / 3 / 10 / 6 / 4 passed; 0 failed` (catchup 2 = sqlite + postgres) |
| sal,sal-postgres `--lib` slices | `ok. 124 passed; 0 failed; 0 ignored; 0 measured; 8872 filtered out; finished in 39.09s` |

*Posture legs (22 checks, release builds of `b0483115`).* Bare: exit 2,
12 PASS / 10 FAIL. Hardened non-sqlcipher: exit 2, 20 / 2. Boot gate armed:
exit 1, refuses to boot. Certified configuration (sqlcipher, encrypt-at-rest,
boot gate, `AI_MEMORY_DB_SYNCHRONOUS=FULL`, operator key pair): **exit 0,
22 PASS / 0 FAIL**. Recorded in `cert-3607/posture-legs-exit-codes.txt`;
recapturable with `scripts/recapture-cert-3607-posture.py`: every child runs in its
own fresh empty cwd, so two consecutive runs of the script give byte-identical
captures, and the run refuses to publish over a bundle that does not match its
`MANIFEST.sha256` as committed in git HEAD (read with `git show HEAD:<path>`, never the file
on disk): the manifest must be in HEAD, the working-tree manifest must be byte-identical to it,
the files and directories under the bundle must equal the manifest set exactly (an extra,
missing or unlisted file or subdirectory, or any symlink, refuses) and every listed digest
must match. A recapture prints `live pragma not observed` where the committed captures
(`posture-bare-env.out:75`, `posture-hardened-env.out:68`) print `agrees`: the old shared cwd
held the store that `rules keygen` made (#7648), while every child now runs in its own empty
cwd and legs 1 and 2 see no store (#7697). The recapture also refuses to publish a capture in
which a sensitive path survives redaction in any decoded view (#7698). The committed bundle
stays bound to the build that produced it (not recaptured here).

**Re-cert trigger — FIRED by #3204 (`src/handlers/federation_receive.rs`,
`src/handlers/federation_signing_check.rs`, `src/identity/sign.rs` — the far-endpoint
filter, signal/resolution domain tags and knob-free wire notes, all inside the standard §5
watch set) and by the test-only `LLVM_PROFILE_FILE` forward in `src/federation/mod.rs`
(`db7181f8`), and DISCHARGED by re-bind (#3607, 2026-09-12).** Both landed on the chain-10
candidate after the 2026-09-11 re-issue bound this document to `b0483115`; the cert-expiry
ancestor check (#3556) correctly reported that bind as drifted for the candidate. Rather than
publish a tip whose certificate would be VOID at the moment of publish, the Conductor re-ran the
§7 acceptance on **both** backends at the exact candidate tip
`ab6f2175077afd47e0a0ac65d5121db97e1d22d5` (fresh throwaway live-pg database), re-measured the §5.4(2)
four-leg posture bundle at **22 checks** on release builds of that tip (`cert-3607/`,
regenerated; see the §2 evidence note), and re-binds this document to that SHA **before** the
push. The top STATUS banner is **LIVE**; the #3502, #3582, #3595 and the 2026-09-11 #3607
records above stay as the firing ledger.

*Evidence (exact `test result:` lines; zero `skip:`; zero `FAILED`).* Captured 2026-09-12 on the
Linux gate host immediately after push gate v3 on the same tip reported reds=0; throwaway live
pg database created for the run; raw named-test listing and the posture captures in
`docs/compliance/evidence/cert-3607/`. Cargo `--no-fail-fast`.

| Invocation | Exact `test result:` line |
|---|---|
| default `--test boot_fail_closed_config_3166` | `ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.77s` |
| default `--test doctor_posture_exit_code_3003` | `ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s` |
| default `--test doctor_synchronous_posture_3553` | `ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.55s` |
| default `--test federation_catchup_posture_3582` | `ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 20.66s` |
| default `--test federation_namespace_gate_3582` | `ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s` |
| default `--test federation_peer_posture_3582` | `ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.28s` |
| default `--test federation_write_ns_scope_2447` | `ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.14s` |
| default `--test posture_control15_pg_resolution_3106` | `ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.12s` |
| default `--lib enterprise_federation_posture federation::peer_posture cli::backup::tests` | `ok. 124 passed; 0 failed; 0 ignored; 0 measured; 8261 filtered out; finished in 39.32s` |
| sal,sal-postgres (live pg) — the same eight suites | `15 / 2 / 3 / 2 / 3 / 10 / 6 / 4 passed; 0 failed` (catchup 2 = sqlite + postgres) |
| sal,sal-postgres `--lib` slices | `ok. 124 passed; 0 failed; 0 ignored; 0 measured; 8874 filtered out; finished in 39.45s` |

*Posture legs (22 checks, release builds of `ab6f2175`).* Bare: exit 2,
12 PASS / 10 FAIL. Hardened non-sqlcipher: exit 2, 20 / 2. Boot gate armed:
exit 1, refuses to boot. Certified configuration (sqlcipher, encrypt-at-rest,
boot gate, `AI_MEMORY_DB_SYNCHRONOUS=FULL`, operator key pair): **exit 0,
22 PASS / 0 FAIL**. Recorded in `cert-3607/posture-legs-exit-codes.txt`;
recapturable with `scripts/recapture-cert-3607-posture.py`: every child runs in its
own fresh empty cwd, so two consecutive runs of the script give byte-identical
captures, and the run refuses to publish over a bundle that does not match its
`MANIFEST.sha256` as committed in git HEAD (the committed file, not the one on disk; see the
recapture note above). The committed bundle stays bound to the build that
produced it (not recaptured here).

**Re-cert trigger — FIRED by #2967 (`src/federation/receive_auth.rs`,
2026-10-28; PR #8269).** One §7-watched path changed. The delta in
`quarantine_unattributed_enabled()` (the route-IN reader of
`AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED`) replaces a local exact-match
(`"1" | "true" | "yes" | "on"`, lowercase only) with the crate-wide house
grammar `crate::security_profile::is_truthy` (case-insensitive, trimmed), so the
route-IN reader and the `asi-hard` posture floor now parse the knob identically.
The other edits in that file are rustdoc and a test comment. No `AI_MEMORY_FED_*`
identifier is added, removed or renamed, and no wire format, signature check or
accept/refuse rule changes. The posture is strictly MORE protective, never
weaker: a value the old reader read as off (for example `TRUE` or ` On `) now
quarantines unattributed inbound rows, which is the fail-closed direction, and
the `federated`, `hive` and `production` shapes pin the knob on at boot.

*Disposition.* **This change does NOT re-mint the certification and does not
approve its own control.** Re-running §5.4(2)–(5) on the certified tier and
re-issuing this document against the new SHA is a Conductor task, tracked by
[**#6063**](https://github.com/alphaonedev/ai-memory-mcp/issues/6063) (WP-B1),
the tracker the STATUS banner names; #2967 only records the voiding. The last
bound determination is the 2026-10-02 re-issue at
`385da3a054c4f82bcdfd51ec2d8f07ca4947f9a5`, the same commit the banner names as
the last LIVE claim. Gate output at this change: `check-cert-expiry: PASS —
federation-wire surface changed AND cert doc re-issued/voided in the same
change (...; banner EXPIRED - → VOID -)` and `check-cert-expiry:
banner voided — the doc makes no live claim; nothing to hold it to`. The §8
statuses below are historical records of earlier binds, not a live claim.

**Re-cert trigger — FIRED by #8743, #8788 and #8789 (`src/federation/mod.rs`,
`src/federation/pull_cursor.rs`, `src/federation/receive.rs`, 2026-11-10; PR #8815).**
Three §7-watched paths changed. The catch-up pull cursor (serve catch-up and the sync
daemon's `sync_cycle_once`, SQLite and PostgreSQL) is no longer derived from a
peer-controlled timestamp: it is capped at the receiver clock, a peer row stamped beyond
the named skew bound is deferred with a named outcome, and the cursor passes a row only
when that row is applied or recorded as refused (WARN log, the
`ai_memory_federation_pull_rows_refused_total{reason}` counter and an outcome entry). A
row that fails `validate_memory` is now recorded instead of dropped silently, and one
permanently refused row no longer halts the rows after it. No `AI_MEMORY_FED_*`
identifier is added, removed or renamed; no wire format, route, signature check or
migration changes. The per-row accept/refuse checks are unchanged, with one addition: a
row whose apply keeps failing transiently while other rows apply is refused as
`hold_stalled` after a bounded number of windows, and recorded like any other refusal. The posture
is strictly MORE protective: rows that were lost or silently dropped are now pulled or
recorded.

*Disposition.* **This change does NOT re-mint the certification and does not approve
its own control.** The re-issue stays with
[**#6063**](https://github.com/alphaonedev/ai-memory-mcp/issues/6063) (WP-B1); this entry
only records the firing against a banner that is already VOID. The last bound
determination remains the 2026-10-02 re-issue at
`385da3a054c4f82bcdfd51ec2d8f07ca4947f9a5`.

---

## 8. Current determination

> **Read this section as history.** The STATUS banner above is VOID, so nothing
> below is a live claim. The latest bound determination is the 2026-10-02
> re-issue at `385da3a054c4f82bcdfd51ec2d8f07ca4947f9a5`; the `f32c18dad`
> status that opens the list below is an earlier, superseded bind, and the
> re-issues recorded in the banner and the §7 firing ledger postdate it.

**Status at `f32c18dadf8a659567960747cc2802186bac9de9` (2026-09-21
re-issue; the v1.0.0 promotion candidate; supersedes the 2026-09-12 #3607
bind at `ab6f2175` below).** The seven §5.4 falsifiability requirements hold
on this SHA — §5.4(1) canonical doc = this document (LIVE banner); §5.4(2)
machine-checked posture = CLOSED at **22 checks** (`cert-f32c18dad/`, four
legs re-measured on release builds of this tip, exits 2/2/1/0, certified
config 22 PASS / 0 FAIL); §5.4(3) Postgres+AGE = executed GREEN in CI on this
tip (`Certified pg+AGE cells`, run 35544846676); §5.4(4) negative lanes =
green (eight named integration binaries + three lib-slice invocations local,
plus `Check (linux-fed/macos-fed,enterprise-fed)` in CI on both backends);
§5.4(5) removal proof = 15 controls load-bearing (`overall: PASS`); §5.4(7)
disconfirmation = §7, discharged for the 12-file wire-path drift
`ab6f2175 → f32c18dad` by this re-issue's acceptance battery. The 2026-09-12
#3607 bind at `ab6f2175` below is superseded and kept as history.

**Status at `ab6f2175077afd47e0a0ac65d5121db97e1d22d5` (2026-09-12
re-bind, [#3607](https://github.com/alphaonedev/ai-memory-mcp/issues/3607);
#3204 federation receive/signing-check hardening now certified; supersedes the 2026-09-11
status at `b0483115` below).** The seven §5.4 falsifiability requirements hold on this SHA —
§5.4(1) canonical doc = this document (LIVE banner); §5.4(2) machine-checked posture =
CLOSED at **22 checks** (`cert-3607/`, four legs re-measured on release builds of this tip);
§5.4(7) disconfirmation = §7, discharged for the #3204 watched-path change by this re-bind's
both-backend acceptance battery (`docs/compliance/evidence/cert-3607/`). The 2026-09-11
re-issue at `b0483115`, the #3595 re-issue at `ad60bead` and the 2026-08-12 mint at
`e22bc93c` remain historical ratification records (next paragraphs).

**Status at `b048311595caa94db435c3dd9b59b02ea4b765f2` (2026-09-11
re-issue, [#3607](https://github.com/alphaonedev/ai-memory-mcp/issues/3607);
#3549 authority resolver, #3553 check #21 and #3199 check #22 certified; superseded by the re-bind above).**
The seven §5.4 falsifiability requirements hold on this SHA — §5.4(1)
canonical doc = this document (LIVE banner); §5.4(2) machine-checked posture =
CLOSED at **22 checks** (`cert-3607/`, four legs re-measured on release
builds of this tip); §5.4(7) disconfirmation = §7, discharged for the
#3549/#3553/#3199 watched-path changes by this re-issue's both-backend
acceptance battery (`docs/compliance/evidence/cert-3607/`). The earlier
same-day #3595 re-issue at `ad60bead` and the 2026-08-12 mint at `e22bc93c`
remain historical ratification records (next paragraphs).

**Status at `ad60beadf602823c4451ff82067f62091aba9a04` (2026-09-11
re-issue, [#3595](https://github.com/alphaonedev/ai-memory-mcp/issues/3595);
#3582 wire contract certified; superseded by the #3607 re-issue above).** The seven §5.4 falsifiability
requirements hold on this SHA as follows — §5.4(1) canonical doc = this
document (LIVE banner); §5.4(2) machine-checked posture = CLOSED at 20
checks (`cert-55/`, unchanged count; #3582 added no posture row);
§5.4(7) disconfirmation = §7, discharged for the #3582 watched-path
change by this re-issue's both-backend acceptance battery
(`docs/compliance/evidence/cert-3595/`). The 2026-08-12 mint at
`e22bc93c` remains the historical ratification record (next paragraph).

**Status at `e22bc93c` (original artifacts at `580d8427`; this re-issue
amended through the merged 2026-08-13 remediation wave — #2915-#2920,
#2925-#2927, #2929 — with posture legs re-captured 2026-08-29 at
certified tip `23f943ca`):** the
seven §5.4 falsifiability requirements are met as follows — §5.4(1)
canonical doc = this document; §5.4(2) machine-checked posture = CLOSED
(four-leg localhost proof **executed and committed at 20 checks** in
`docs/compliance/evidence/cert-55/`: bare→exit 2 / **10 FAIL of 20**,
hardened-non-sqlcipher→exit 2 / 2 FAIL (27/27 knobs at floor),
hardened-with-boot-gate-armed→ **boot refusal** demonstrated,
hardened-sqlcipher-armed→exit 0 / **20 PASS**. Bind remains
`e22bc93c`; this recapture does not re-mint. `cert-54/` remains the
removal-proof evidence of record); §5.4(3) executed pg+AGE+pgvector = green on the cert SHA at
the pinned triple (single-node CI; see §3 stack-evidence note);
§5.4(4) adversarial negative lanes = covered (including the five
previously-omitted in-tree lanes named in §4); §5.4(5) removal proof =
CLOSED for all **7** control rows — `overall: PASS`, with
`peer_enrolled_in_allowlist` upgraded from defense-in-depth/masked to
**individually PROVEN on both inbound lanes** (#2912 item 1);
§5.4(6) NOT-COVERED = §6 above (throughput cells now carry produced,
host-cited figures via #2929; scale envelope: peers MEASURED, agents
still a derived ceiling) + supersession of the v0.7.0-era docs;
§5.4(7) disconfirmation clause = §7 above, mechanized in CI by #2915.

### Ratification (2026-08-12)

On 2026-08-12 a **5-agent adversarial ratification vote** — independent
Fable-5 voters; lenses **spec-literalism / evidence-completeness /
security-posture-fail-closed / overclaim-blast-radius /
disconfirmation-provenance**; each instructed to refute; commit-pinned
read-only at `580d8427` — returned **5× CERTIFY-WITH-CAVEATS, 0
WITHHOLD**. The Fable-5 orchestrator (sole approver) ruled
**CERTIFIED (within scope) SUSTAINED**. The caveats are the work list
this re-issue and the companion PRs / issues dispose.

### Minting conditions (a)–(c)

| Condition | Disposition |
|---|---|
| **(a)** cert artifacts committed and passing CI | **Met.** PR #2910 merged as `580d8427`. The minting-condition evidence is the **commit-level** check-run set on that SHA: `gh api repos/alphaonedev/ai-memory-mcp/commits/580d8427/check-runs --paginate --jq '.check_runs \| group_by(.conclusion) \| map({conclusion: .[0].conclusion, count: length})'` → `[{"conclusion":"skipped","count":1},{"conclusion":"success","count":46}]` — **47 check-runs: 46 SUCCESS + 1 SKIPPED** (`Regenerate bench baseline (ubuntu-latest, median-of-3)` — the intentional bench skip). Zero failures. The PR #2910 `statusCheckRollup` surface is a different GitHub query and reports 42 (41 SUCCESS + 1 SKIPPED); the five commit-level runs absent from that rollup are Android emulator runtime, iOS Simulator runtime, Bash integration (`test-batman-mode-suite.sh`), Rust integration (`issue_800_batman_mode`), and Surface stability (load-bearing symbols). Both queries are true of their respective surfaces; the SHA-level 47 is the minting-condition count. |
| **(b)** capability-inventory JSON re-derivation | **MET (2026-08-13).** At the mint SHA `580d8427`, the only capability inventory in `docs/compliance/_inventory/` was the v0.7.0-era `v0.7.0-capabilities.json` (alongside its summary/test-plan/registry-submission siblings) — no v1.0.0 re-derivation existed, and the condition was waived as a minting blocker with the staleness disclosed in the `docs/compliance/honest-limitations.md` currency note (currency note pointing at #1938). The inventory is **not load-bearing for the five §1 security guarantees** (those rest on the posture gate, the removal proofs, and the executed negative lanes). Re-derivation, Task B / [**#2916**](https://github.com/alphaonedev/ai-memory-mcp/pull/2916) (`feat/1938-capability-inventory-v100`), **merged 2026-08-13** (`bdcd890d`, Fable 5 pre-merge audit: 114/114 anchors, exact 11851 = 7580 + 4271 test-count reconciliation) — `docs/compliance/_inventory/v1.0.0-capabilities.json` (46 rows @ `580d8427`, schema 89, MCP full 103) now exists at the branch tip. |
| **(c)** the final AI-NHI re-cert vote | **Met.** The 2026-08-12 vote above. |

**Verdict: CERTIFIED (within scope).** An F500 may treat the five §1
guarantees as certified inside the architected envelope, subject to
every §6 NOT-COVERED disclosure (none of which have been softened)
and to the caveat dispositions below. This is not a rubber stamp; it
is the evidence-bound, mechanically-checkable answer to the 2026-08-01
ruling, ratified under adversarial review.

### Caveat dispositions

| Finding | Disposition |
|---|---|
| F1 HIGH — 500–1000 / ≤50 presented without the federation.md qualifier | This re-issue §1 + §6. |
| F2 — §8 still said NOT-YET | This section. |
| F3 — "43 entries/sec measured" has no in-tree producer | Struck; §6 now points at enterprise-deployment.md §11.1. |
| F4 — bare leg "8 FAIL" vs recorded 6 | **Reconciled 2026-08-13:** the 2026-08-12 capture recorded **6 FAIL of 16** (pre-#2918 posture). The remediation wave added posture checks #17/#18 (#2918) and made the pins row FAIL honestly under `standard` (#2927), so the re-captured bare leg now records **8 FAIL of 18** — a *different, larger* posture, not a reversion. §2 and §8 state 8/18 for the current tree; the 6/16 figure was true of the superseded artifacts only. |
| F5 — evidence chain in gitignored `.local-runs/` | Committed at `docs/compliance/evidence/cert-54/` (this re-issue), re-captured 2026-08-13 at the post-remediation tree; the final-map full-harness `overall: PASS` log now exists (first-pass CERT-RED retained as the rigor trail). |
| F6 — `peer_enrolled_in_allowlist` call-site premise wrong; individual removal masked | Corrected in §4 + harness NOTE; **CLOSED 2026-08-13** — #2912 item 1 (PR #2919) landed the decisive tests and the harness proves BOTH lanes (`removal-proof-full.log`, 7/7 PROVEN). Items 2-3 of #2912 remain open. |
| F7 — §7 expiry trigger mechanized nowhere | **CLOSED** — Task C / [**#2915**](https://github.com/alphaonedev/ai-memory-mcp/pull/2915) merged 2026-08-13; the `cert-expiry-gate` job runs on every PR (red check until the operator-gated branch-protection API call adds it to the live required set). |
| F8 — boot-refusal opt-in / unattested; doctor attests its own process; `FED_REQUIRE_POLICY_CURRENT=0` escapes | **PARTIALLY CLOSED 2026-08-13** — #2911 items 1-2 (PR #2918): posture checks #17/#18 self-attest the boot gate and pin FED-RQ-03, and `posture-hardened-boot-refusal.out` demonstrates the armed refusal. Items 3-4 (pin-file parse; doctor attests its own process) remain OPEN in #2911. |
| F9 — campaign docs on PG16/AGE1.6.0/pgvector0.8.4 vs certified PG18.4/AGE1.7.0/pgvector0.8.5 | §3 stack-evidence note. Campaign-doc refresh: [#2913](https://github.com/alphaonedev/ai-memory-mcp/issues/2913). |
| F10 LOWs — landing SHA, signer wording, omitted lanes, encryption-gate conflation, §4→§6 numbering | This re-issue. `docs/at-a-glance.html` v0.9-era copy: #2913 item 1 (out of this document's file set). |

## Amendment ledger (rule B, append-only)

### Amendment 2026-11-14

- path: src/federation/sync.rs

### Amendment 2026-11-21

- path: src/federation/mod.rs

### Amendment 2026-12-02

- path: src/handlers/federation_signing_check.rs

### Amendment 2026-12-02

- path: src/federation/dlq_class.rs
- path: src/federation/erasure_outbox.rs
- path: src/federation/identity/credential.rs
- path: src/federation/identity/outbound.rs
- path: src/federation/identity/reconcile.rs
- path: src/federation/identity/renewal.rs
- path: src/federation/mod.rs
- path: src/federation/outbound_scope_tests.rs
- path: src/federation/peer.rs
- path: src/federation/peer_posture.rs
- path: src/federation/peer_tasks.rs
- path: src/federation/receive.rs
- path: src/federation/receive_auth.rs
- path: src/handlers/federation_receive.rs

### Amendment 2026-12-02

- path: src/handlers/federation_receive.rs

### Amendment 2026-12-02

- path: src/federation/push_dlq.rs
- path: src/handlers/federation_receive.rs

### Amendment 2026-12-02

- path: src/handlers/federation_receive.rs

### Amendment 2026-12-02

- path: src/federation/receive_auth.rs

### Amendment 2026-12-02

- path: src/federation/receive_auth.rs
- path: src/federation/sync.rs
- path: src/handlers/federation_receive.rs
- path: src/handlers/federation_signing_check.rs

### Amendment 2026-12-02

- path: src/federation/mod.rs
- path: src/federation/peer.rs
- path: src/federation/pull_cursor.rs
- path: src/federation/pull_seq.rs
- path: src/federation/receive.rs
- path: src/handlers/federation_receive.rs

### Amendment 2026-12-02

- id: AI_MEMORY_FED_PEER_ATTESTATION
- path: src/federation/pull_cursor.rs
- path: src/federation/receive.rs
- path: src/federation/signing.rs
- path: src/handlers/federation_receive.rs
- path: src/handlers/federation_signing_check.rs

### Amendment 2026-12-02

- path: src/federation/mod.rs
- path: src/handlers/federation_receive.rs

### Amendment 2026-12-02

- path: src/federation/mod.rs
- path: src/federation/shared_source.rs

### Amendment 2026-12-03

- id: AI_MEMORY_FED_PEER_FINGERPRINTS

### Amendment 2026-12-03

- path: src/federation/pull_cursor.rs
- path: src/federation/receive.rs

### Amendment 2026-12-04

- id: AI_MEMORY_FED_PEER_FINGERPRINTS

### Amendment 2026-12-04

- path: src/federation/receive.rs

### Amendment 2026-12-05

- path: src/federation/push_dlq.rs
- path: src/federation/shared_source.rs

### Amendment 2026-12-12

- id: AI_MEMORY_FED_SYNC_TRUST_PEER
- path: src/federation/erasure_outbox.rs
- path: src/federation/peer_attestation.rs
- path: src/federation/push_dlq.rs
- path: src/federation/sync_daemon_push.rs

### Amendment 2026-12-16

- path: src/federation/peer_attestation.rs
- path: src/federation/receive_auth.rs
- path: src/federation/signing.rs
- path: src/handlers/federation_signing_check.rs

### Amendment 2026-12-18

- id: AI_MEMORY_FED_CERT_PEER_BINDING_MAP
- id: AI_MEMORY_FED_DLQ_DEPTH_WARN_THRESHOLD
- id: AI_MEMORY_FED_REQUIRE_SIG
- path: src/federation/config.rs
- path: src/federation/constants.rs
- path: src/federation/embedding.rs
- path: src/federation/erasure_outbox.rs
- path: src/federation/freshness.rs
- path: src/federation/identity/outbound.rs
- path: src/federation/identity/renewal.rs
- path: src/federation/mod.rs
- path: src/federation/outbound_scope.rs
- path: src/federation/outbound_scope/dispatch.rs
- path: src/federation/outbound_scope/mod.rs
- path: src/federation/outbound_scope/policy.rs
- path: src/federation/peer.rs
- path: src/federation/peer_id.rs
- path: src/federation/pull_cursor.rs
- path: src/federation/pull_seq.rs
- path: src/federation/push_dlq.rs
- path: src/federation/push_dlq/classify.rs
- path: src/federation/push_dlq/erased.rs
- path: src/federation/push_dlq/mod.rs
- path: src/federation/push_dlq/postgres.rs
- path: src/federation/push_dlq/replay.rs
- path: src/federation/push_dlq/sink.rs
- path: src/federation/push_dlq/sqlite.rs
- path: src/federation/push_dlq/tests.rs
- path: src/federation/push_lanes.rs
- path: src/federation/receive.rs
- path: src/federation/receive/helpers.rs
- path: src/federation/receive/legacy.rs
- path: src/federation/receive/mod.rs
- path: src/federation/receive/sal.rs
- path: src/federation/receive/tests.rs
- path: src/federation/receive_auth.rs
- path: src/federation/receive_auth/flags.rs
- path: src/federation/receive_auth/lanes.rs
- path: src/federation/receive_auth/mod.rs
- path: src/federation/receive_auth/namespace.rs
- path: src/federation/receive_auth/tests.rs
- path: src/federation/receive_auth/transition.rs
- path: src/federation/rewind_intent.rs
- path: src/federation/shared_source.rs
- path: src/federation/signing.rs
- path: src/federation/sync.rs
- path: src/federation/sync/ack.rs
- path: src/federation/sync/broadcast_control.rs
- path: src/federation/sync/broadcast_graph.rs
- path: src/federation/sync/broadcast_memory.rs
- path: src/federation/sync/mod.rs
- path: src/federation/sync/transport.rs
- path: src/federation/sync_daemon_push.rs
- path: src/federation/tests/catchup.rs
- path: src/federation/tests/config_and_mtls.rs
- path: src/federation/tests/mod.rs
- path: src/federation/tests/quorum_broadcast.rs
- path: src/federation/tests/quorum_drift_retry.rs
- path: src/handlers/federation_receive.rs
- path: src/handlers/federation_receive/attestation.rs
- path: src/handlers/federation_receive/auth_gates.rs
- path: src/handlers/federation_receive/pending_scope.rs
- path: src/handlers/federation_receive/push_coordination.rs
- path: src/handlers/federation_receive/push_memories.rs
- path: src/handlers/federation_receive/push_mutations.rs
- path: src/handlers/federation_receive/push_types.rs
- path: src/handlers/federation_receive/tests/attribution_tests.rs
- path: src/handlers/federation_receive/tests/helpers.rs
- path: src/handlers/federation_receive/tests/mod.rs
- path: src/handlers/federation_receive/wire_types.rs
- path: src/handlers/federation_signing_check.rs
- path: src/handlers/federation_signing_check/fed_p2d_credential_resolution_tests.rs
- path: src/handlers/federation_signing_check/fleet_control.rs
- path: src/handlers/federation_signing_check/nonce.rs
- path: src/handlers/federation_signing_check/push_archives_meta.rs
- path: src/handlers/federation_signing_check/push_governance.rs
- path: src/handlers/federation_signing_check/push_graph.rs
- path: src/handlers/federation_signing_check/push_memories.rs
- path: src/handlers/federation_signing_check/push_types.rs
- path: src/handlers/federation_signing_check/sal_boundary_961_tests.rs
- path: src/handlers/federation_signing_check/verify.rs

### Amendment 2026-12-19

- path: src/federation/receive/tests.rs

### Amendment 2026-12-20

- path: src/federation/peer.rs
- path: src/federation/tests/config_and_mtls.rs
- path: src/handlers/federation_signing_check/sal_boundary_961_tests.rs

### Amendment 2026-12-20

- id: AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS
- id: AI_MEMORY_FED_GOVERNANCE_FAIL_OPEN_ON_ERROR
- id: AI_MEMORY_FED_PERMISSIONS_MODE
- id: AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED
- id: AI_MEMORY_FED_REQUIRE_
- id: AI_MEMORY_FED_REQUIRE_POLICY_CURRENT
- id: AI_MEMORY_FED_REQUIRE_WRITE_SIG
- path: src/federation/constants.rs
- path: src/federation/db_handle.rs
- path: src/federation/identity/renewal.rs
- path: src/federation/identity/resolver.rs
- path: src/federation/inbound_attest.rs
- path: src/federation/mod.rs
- path: src/federation/peer_enrollment_policy.rs
- path: src/federation/peer_posture.rs
- path: src/federation/peer_reputation.rs
- path: src/federation/pull_cursor.rs
- path: src/federation/push_dlq/classify.rs
- path: src/federation/push_dlq/sqlite.rs
- path: src/federation/receive/helpers.rs
- path: src/federation/receive/legacy.rs
- path: src/federation/receive/mod.rs
- path: src/federation/receive/sal.rs
- path: src/federation/receive_auth/lanes.rs
- path: src/federation/receive_auth/namespace.rs
- path: src/federation/receive_auth/transition.rs
- path: src/federation/sync/ack.rs
- path: src/federation/wire_consts.rs
- path: src/handlers/federation_receive.rs
- path: src/handlers/federation_receive/attestation.rs
- path: src/handlers/federation_receive/wire_types.rs
- path: src/handlers/federation_signing_check/verify.rs

### Amendment 2026-12-20

- id: AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT
- path: src/federation/peer_enrollment_policy.rs
- path: src/federation/receive_auth/flags.rs
- path: src/federation/signing.rs

### Amendment 2026-12-20

- path: src/federation/outbound_scope/policy.rs
- path: src/federation/peer_posture.rs
- path: src/federation/push_dlq_cap.rs

### Amendment 2026-12-20

- path: src/federation/reflection_bookkeeping.rs

### Amendment 2026-12-20

- path: src/federation/inbound_taint.rs
- path: src/federation/ns_meta_ancestor_gate.rs
- path: src/federation/receive_auth/transition.rs
- path: src/federation/reflection_bookkeeping.rs
- path: src/models/federation_store_dto.rs
- path: src/storage/sqlite_federation_helpers.rs
- path: src/store/sal_reflect/fed_helpers.rs

### Amendment 2026-12-21

- id: AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS
- id: AI_MEMORY_FED_CERT_PEER_BINDING
- id: AI_MEMORY_FED_REQUIRE_POLICY_CURRENT
- path: src/federation/erasure_outbox.rs
- path: src/federation/pull_cursor.rs
- path: src/federation/sync/broadcast_control.rs
- path: src/federation/sync/broadcast_memory.rs
- path: src/handlers/federation_receive/auth_gates.rs
- path: src/handlers/federation_receive/pending_scope.rs
- path: src/handlers/federation_receive/push_coordination.rs
- path: src/handlers/federation_receive/push_memories.rs
- path: src/handlers/federation_signing_check/push_graph.rs
- path: src/handlers/federation_signing_check/push_memories.rs
- path: src/handlers/federation_signing_check/verify.rs
- path: src/models/reflection_cap.rs
- path: src/models/security_floor_flags.rs

### Amendment 2026-12-21

- path: src/federation/reflection_bookkeeping.rs
- path: src/handlers/federation_signing_check.rs
- path: src/handlers/federation_signing_check/verify.rs

### Amendment 2026-12-21

- path: src/checkpoints/reserved_kind.rs

### Amendment 2026-12-21

- path: src/federation/identity/renewal.rs

### Amendment 2026-12-21

- path: src/federation/erasure_outbox.rs
- path: src/federation/identity/chain.rs
- path: src/federation/identity/credential.rs
- path: src/federation/push_lanes.rs
- path: src/federation/tests/config_and_mtls.rs

### Amendment 2026-12-21

- id: AI_MEMORY_FED_DLQ_DEPTH_WARN_THRESHOLD
- path: src/federation/push_dlq/replay.rs
- path: src/federation/sync/broadcast_memory.rs
- path: src/handlers/federation_receive/push_coordination.rs
- path: src/handlers/federation_receive/push_memories.rs
- path: src/handlers/federation_receive/push_mutations.rs
- path: src/handlers/federation_signing_check/push_governance.rs
- path: src/handlers/federation_signing_check/push_graph.rs
- path: src/handlers/federation_signing_check/push_memories.rs

### Amendment 2026-12-21

- path: src/federation/applied_wake.rs

### Amendment 2026-12-21

- path: src/handlers/federation_signing_check.rs
- path: src/handlers/federation_signing_check/verify.rs

### Amendment 2026-12-22

- id: AI_MEMORY_FED_QUORUM_PEERS
- path: src/federation/applied_wake.rs
- path: src/federation/inbound_taint.rs
- path: src/federation/mod.rs
- path: src/federation/pull_cursor.rs
- path: src/federation/pull_seq.rs
- path: src/federation/push_lanes.rs
- path: src/federation/receive/helpers.rs
- path: src/federation/receive/mod.rs
- path: src/federation/receive/tests.rs
- path: src/federation/shared_source.rs
- path: src/federation/tests/catchup.rs
- path: src/federation/tests/mod.rs
- path: src/handlers/federation_receive.rs

### Amendment 2026-12-22

- id: AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS
- id: AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT
- id: AI_MEMORY_FED_REQUIRE_SIG
- path: crates/ai-memory-core/src/models/federation_store_dto.rs
- path: crates/ai-memory-core/src/models/peer_posture.rs
- path: crates/ai-memory-core/src/models/reflection_cap.rs
- path: crates/ai-memory-core/src/models/security_floor_flags.rs
- path: crates/ai-memory-federation/src/applied_wake.rs
- path: crates/ai-memory-federation/src/capped_body.rs
- path: crates/ai-memory-federation/src/config.rs
- path: crates/ai-memory-federation/src/constants.rs
- path: crates/ai-memory-federation/src/db_handle.rs
- path: crates/ai-memory-federation/src/dlq_class.rs
- path: crates/ai-memory-federation/src/embedding.rs
- path: crates/ai-memory-federation/src/erasure_outbox.rs
- path: crates/ai-memory-federation/src/freshness.rs
- path: crates/ai-memory-federation/src/identity/chain.rs
- path: crates/ai-memory-federation/src/identity/credential.rs
- path: crates/ai-memory-federation/src/identity/inventory.rs
- path: crates/ai-memory-federation/src/identity/issuer.rs
- path: crates/ai-memory-federation/src/identity/mod.rs
- path: crates/ai-memory-federation/src/identity/outbound.rs
- path: crates/ai-memory-federation/src/identity/reconcile.rs
- path: crates/ai-memory-federation/src/identity/renewal.rs
- path: crates/ai-memory-federation/src/identity/resolver.rs
- path: crates/ai-memory-federation/src/identity/trust_bundle.rs
- path: crates/ai-memory-federation/src/inbound_attest.rs
- path: crates/ai-memory-federation/src/inbound_taint.rs
- path: crates/ai-memory-federation/src/lib.rs
- path: crates/ai-memory-federation/src/ns_meta_ancestor_gate.rs
- path: crates/ai-memory-federation/src/outbound_scope/dispatch.rs
- path: crates/ai-memory-federation/src/outbound_scope/mod.rs
- path: crates/ai-memory-federation/src/outbound_scope/policy.rs
- path: crates/ai-memory-federation/src/outbound_scope_serve.rs
- path: crates/ai-memory-federation/src/outbound_scope_serve_tests.rs
- path: crates/ai-memory-federation/src/outbound_scope_tests.rs
- path: crates/ai-memory-federation/src/peer.rs
- path: crates/ai-memory-federation/src/peer_attestation.rs
- path: crates/ai-memory-federation/src/peer_enrollment_policy.rs
- path: crates/ai-memory-federation/src/peer_id.rs
- path: crates/ai-memory-federation/src/peer_posture.rs
- path: crates/ai-memory-federation/src/peer_reputation.rs
- path: crates/ai-memory-federation/src/peer_tasks.rs
- path: crates/ai-memory-federation/src/pull_cursor.rs
- path: crates/ai-memory-federation/src/pull_seq.rs
- path: crates/ai-memory-federation/src/push_dlq/classify.rs
- path: crates/ai-memory-federation/src/push_dlq/erased.rs
- path: crates/ai-memory-federation/src/push_dlq/mod.rs
- path: crates/ai-memory-federation/src/push_dlq/postgres.rs
- path: crates/ai-memory-federation/src/push_dlq/replay.rs
- path: crates/ai-memory-federation/src/push_dlq/sink.rs
- path: crates/ai-memory-federation/src/push_dlq/sqlite.rs
- path: crates/ai-memory-federation/src/push_dlq/tests.rs
- path: crates/ai-memory-federation/src/push_dlq_cap.rs
- path: crates/ai-memory-federation/src/push_lanes.rs
- path: crates/ai-memory-federation/src/quorum.rs
- path: crates/ai-memory-federation/src/quorum/quorum_tests.rs
- path: crates/ai-memory-federation/src/receive/helpers.rs
- path: crates/ai-memory-federation/src/receive/helpers_for_test.rs
- path: crates/ai-memory-federation/src/receive/legacy.rs
- path: crates/ai-memory-federation/src/receive/mod.rs
- path: crates/ai-memory-federation/src/receive/sal.rs
- path: crates/ai-memory-federation/src/receive_auth/flags.rs
- path: crates/ai-memory-federation/src/receive_auth/lanes.rs
- path: crates/ai-memory-federation/src/receive_auth/mod.rs
- path: crates/ai-memory-federation/src/receive_auth/namespace.rs
- path: crates/ai-memory-federation/src/receive_auth/tests.rs
- path: crates/ai-memory-federation/src/receive_auth/transition.rs
- path: crates/ai-memory-federation/src/reflection_bookkeeping.rs
- path: crates/ai-memory-federation/src/rewind_intent.rs
- path: crates/ai-memory-federation/src/shared_source.rs
- path: crates/ai-memory-federation/src/signing.rs
- path: crates/ai-memory-federation/src/sync/ack.rs
- path: crates/ai-memory-federation/src/sync/broadcast_control.rs
- path: crates/ai-memory-federation/src/sync/broadcast_graph.rs
- path: crates/ai-memory-federation/src/sync/broadcast_memory.rs
- path: crates/ai-memory-federation/src/sync/mod.rs
- path: crates/ai-memory-federation/src/sync/transport.rs
- path: crates/ai-memory-federation/src/sync_daemon_push.rs
- path: crates/ai-memory-federation/src/tests/config_and_mtls.rs
- path: crates/ai-memory-federation/src/tests/mod.rs
- path: crates/ai-memory-federation/src/tests/quorum_broadcast.rs
- path: crates/ai-memory-federation/src/tests/quorum_drift_retry.rs
- path: crates/ai-memory-federation/src/vector_clock.rs
- path: crates/ai-memory-federation/src/wire_consts.rs
- path: crates/ai-memory-http/src/federation_receive.rs
- path: crates/ai-memory-http/src/federation_receive/attestation.rs
- path: crates/ai-memory-http/src/federation_receive/auth_gates.rs
- path: crates/ai-memory-http/src/federation_receive/pending_scope.rs
- path: crates/ai-memory-http/src/federation_receive/push_coordination.rs
- path: crates/ai-memory-http/src/federation_receive/push_memories.rs
- path: crates/ai-memory-http/src/federation_receive/push_mutations.rs
- path: crates/ai-memory-http/src/federation_receive/push_types.rs
- path: crates/ai-memory-http/src/federation_receive/tests/attribution_tests.rs
- path: crates/ai-memory-http/src/federation_receive/tests/helpers.rs
- path: crates/ai-memory-http/src/federation_receive/tests/mod.rs
- path: crates/ai-memory-http/src/federation_receive/wire_types.rs
- path: crates/ai-memory-http/src/federation_signing_check.rs
- path: crates/ai-memory-http/src/federation_signing_check/fed_p2d_credential_resolution_tests.rs
- path: crates/ai-memory-http/src/federation_signing_check/fleet_control.rs
- path: crates/ai-memory-http/src/federation_signing_check/nonce.rs
- path: crates/ai-memory-http/src/federation_signing_check/push_archives_meta.rs
- path: crates/ai-memory-http/src/federation_signing_check/push_governance.rs
- path: crates/ai-memory-http/src/federation_signing_check/push_graph.rs
- path: crates/ai-memory-http/src/federation_signing_check/push_memories.rs
- path: crates/ai-memory-http/src/federation_signing_check/push_types.rs
- path: crates/ai-memory-http/src/federation_signing_check/sal_boundary_961_tests.rs
- path: crates/ai-memory-http/src/federation_signing_check/verify.rs
- path: crates/ai-memory-http/src/federation_sync_since.rs
- path: crates/ai-memory-http/src/federation_wire_notes.rs
- path: crates/ai-memory-sal/src/sal_reflect/fed_helpers.rs
- path: crates/ai-memory-store-sqlite/src/checkpoints/reserved_kind.rs
- path: crates/ai-memory-store-sqlite/src/storage/sqlite_federation_helpers.rs
- path: src/checkpoints/reserved_kind.rs
- path: src/federation.rs
- path: src/federation/applied_wake.rs
- path: src/federation/capped_body.rs
- path: src/federation/config.rs
- path: src/federation/constants.rs
- path: src/federation/db_handle.rs
- path: src/federation/dlq_class.rs
- path: src/federation/embedding.rs
- path: src/federation/erasure_outbox.rs
- path: src/federation/freshness.rs
- path: src/federation/identity/chain.rs
- path: src/federation/identity/credential.rs
- path: src/federation/identity/inventory.rs
- path: src/federation/identity/issuer.rs
- path: src/federation/identity/mod.rs
- path: src/federation/identity/outbound.rs
- path: src/federation/identity/reconcile.rs
- path: src/federation/identity/renewal.rs
- path: src/federation/identity/resolver.rs
- path: src/federation/identity/trust_bundle.rs
- path: src/federation/inbound_attest.rs
- path: src/federation/inbound_taint.rs
- path: src/federation/mod.rs
- path: src/federation/ns_meta_ancestor_gate.rs
- path: src/federation/outbound_scope/dispatch.rs
- path: src/federation/outbound_scope/mod.rs
- path: src/federation/outbound_scope/policy.rs
- path: src/federation/outbound_scope_serve.rs
- path: src/federation/outbound_scope_serve_tests.rs
- path: src/federation/outbound_scope_tests.rs
- path: src/federation/peer.rs
- path: src/federation/peer_attestation.rs
- path: src/federation/peer_enrollment_policy.rs
- path: src/federation/peer_id.rs
- path: src/federation/peer_posture.rs
- path: src/federation/peer_reputation.rs
- path: src/federation/peer_tasks.rs
- path: src/federation/pull_cursor.rs
- path: src/federation/pull_seq.rs
- path: src/federation/push_dlq/classify.rs
- path: src/federation/push_dlq/erased.rs
- path: src/federation/push_dlq/mod.rs
- path: src/federation/push_dlq/postgres.rs
- path: src/federation/push_dlq/replay.rs
- path: src/federation/push_dlq/sink.rs
- path: src/federation/push_dlq/sqlite.rs
- path: src/federation/push_dlq/tests.rs
- path: src/federation/push_dlq_cap.rs
- path: src/federation/push_lanes.rs
- path: src/federation/quorum.rs
- path: src/federation/receive/helpers.rs
- path: src/federation/receive/legacy.rs
- path: src/federation/receive/mod.rs
- path: src/federation/receive/sal.rs
- path: src/federation/receive_auth/flags.rs
- path: src/federation/receive_auth/lanes.rs
- path: src/federation/receive_auth/mod.rs
- path: src/federation/receive_auth/namespace.rs
- path: src/federation/receive_auth/tests.rs
- path: src/federation/receive_auth/transition.rs
- path: src/federation/reflection_bookkeeping.rs
- path: src/federation/rewind_intent.rs
- path: src/federation/shared_source.rs
- path: src/federation/signing.rs
- path: src/federation/sync/ack.rs
- path: src/federation/sync/broadcast_control.rs
- path: src/federation/sync/broadcast_graph.rs
- path: src/federation/sync/broadcast_memory.rs
- path: src/federation/sync/mod.rs
- path: src/federation/sync/transport.rs
- path: src/federation/sync_daemon_push.rs
- path: src/federation/tests/config_and_mtls.rs
- path: src/federation/tests/mod.rs
- path: src/federation/tests/quorum_broadcast.rs
- path: src/federation/tests/quorum_drift_retry.rs
- path: src/federation/vector_clock.rs
- path: src/federation/wire_consts.rs
- path: src/handlers/federation_receive.rs
- path: src/handlers/federation_receive/attestation.rs
- path: src/handlers/federation_receive/auth_gates.rs
- path: src/handlers/federation_receive/pending_scope.rs
- path: src/handlers/federation_receive/push_coordination.rs
- path: src/handlers/federation_receive/push_memories.rs
- path: src/handlers/federation_receive/push_mutations.rs
- path: src/handlers/federation_receive/push_types.rs
- path: src/handlers/federation_receive/tests/attribution_tests.rs
- path: src/handlers/federation_receive/tests/helpers.rs
- path: src/handlers/federation_receive/tests/mod.rs
- path: src/handlers/federation_receive/wire_types.rs
- path: src/handlers/federation_signing_check.rs
- path: src/handlers/federation_signing_check/fed_p2d_credential_resolution_tests.rs
- path: src/handlers/federation_signing_check/fleet_control.rs
- path: src/handlers/federation_signing_check/nonce.rs
- path: src/handlers/federation_signing_check/push_archives_meta.rs
- path: src/handlers/federation_signing_check/push_governance.rs
- path: src/handlers/federation_signing_check/push_graph.rs
- path: src/handlers/federation_signing_check/push_memories.rs
- path: src/handlers/federation_signing_check/push_types.rs
- path: src/handlers/federation_signing_check/sal_boundary_961_tests.rs
- path: src/handlers/federation_signing_check/verify.rs
- path: src/models/federation_store_dto.rs
- path: src/models/peer_posture.rs
- path: src/models/reflection_cap.rs
- path: src/models/security_floor_flags.rs
- path: src/storage/sqlite_federation_helpers.rs
- path: src/store/sal_reflect/fed_helpers.rs

### Amendment 2026-12-23

- path: crates/ai-memory-federation/src/rewind_intent.rs
- path: crates/ai-memory-federation/src/tests/mod.rs
- path: crates/ai-memory-federation/src/tests/quorum_broadcast.rs

### Amendment 2026-12-24

- id: AI_MEMORY_FED_CONTROL_SIGNERS
- id: AI_MEMORY_FED_MAX_IN_FLIGHT_PER_PEER
- id: AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED
- id: AI_MEMORY_FED_REQUIRE_WRITE_SIG
- id: AI_MEMORY_FED_SKIP_PRIVATE_PUSH
- path: crates/ai-memory-federation/src/inbound_attest.rs
- path: crates/ai-memory-federation/src/lib.rs
- path: crates/ai-memory-federation/src/outbound_scope/policy.rs
- path: crates/ai-memory-federation/src/peer_tasks.rs
- path: crates/ai-memory-federation/src/pull_cursor.rs
- path: crates/ai-memory-federation/src/push_dlq/maintenance.rs
- path: crates/ai-memory-federation/src/push_dlq/mod.rs
- path: crates/ai-memory-federation/src/push_dlq/postgres.rs
- path: crates/ai-memory-federation/src/push_dlq/replay.rs
- path: crates/ai-memory-federation/src/push_dlq/sink.rs
- path: crates/ai-memory-federation/src/push_dlq/sqlite.rs
- path: crates/ai-memory-federation/src/push_dlq/tests.rs
- path: crates/ai-memory-federation/src/receive/legacy.rs
- path: crates/ai-memory-federation/src/receive/sal.rs
- path: crates/ai-memory-federation/src/receive_auth/transition.rs
- path: crates/ai-memory-federation/src/rewind_intent.rs
- path: crates/ai-memory-federation/src/rewind_intent_ledger.rs
- path: crates/ai-memory-federation/src/sync/ack.rs
- path: crates/ai-memory-federation/src/sync/broadcast_control.rs
- path: crates/ai-memory-federation/src/sync/broadcast_graph.rs
- path: crates/ai-memory-federation/src/sync/broadcast_memory.rs
- path: crates/ai-memory-federation/src/sync/fanout_control.rs
- path: crates/ai-memory-federation/src/sync/mod.rs
- path: crates/ai-memory-federation/src/sync/transport.rs
- path: crates/ai-memory-federation/src/tests/quorum_broadcast.rs
- path: crates/ai-memory-federation/src/tests/quorum_drift_retry.rs
- path: crates/ai-memory-http/src/federation_receive.rs
- path: crates/ai-memory-http/src/federation_receive/attestation.rs
- path: crates/ai-memory-http/src/federation_receive/pending_scope.rs
- path: crates/ai-memory-http/src/federation_receive/push_coordination.rs
- path: crates/ai-memory-http/src/federation_receive/push_memories.rs
- path: crates/ai-memory-http/src/federation_receive/push_mutations.rs
- path: crates/ai-memory-http/src/federation_receive/tests/helpers.rs
- path: crates/ai-memory-http/src/federation_receive/tests/mod.rs
- path: crates/ai-memory-http/src/federation_receive/wire_types.rs
- path: crates/ai-memory-http/src/federation_signing_check.rs
- path: crates/ai-memory-http/src/federation_signing_check/fleet_control.rs
- path: crates/ai-memory-http/src/federation_signing_check/push_governance.rs
- path: crates/ai-memory-http/src/federation_signing_check/push_graph.rs
- path: crates/ai-memory-http/src/federation_signing_check/push_memories.rs
- path: crates/ai-memory-http/src/federation_signing_check/push_types.rs
- path: crates/ai-memory-http/src/federation_sync_since.rs

### Amendment 2026-12-25

- id: AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS
- id: AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT
- id: AI_MEMORY_FED_TRUST_DOMAIN
- path: crates/ai-memory-federation/src/inbound_attest.rs
- path: crates/ai-memory-federation/src/inbound_taint.rs
- path: crates/ai-memory-federation/src/lib.rs
- path: crates/ai-memory-federation/src/outbound_scope/policy.rs
- path: crates/ai-memory-federation/src/peer_reputation.rs
- path: crates/ai-memory-federation/src/peer_reputation_extra_tests.rs
- path: crates/ai-memory-federation/src/pull_cursor.rs
- path: crates/ai-memory-federation/src/push_dlq/erased.rs
- path: crates/ai-memory-federation/src/push_dlq/maintenance.rs
- path: crates/ai-memory-federation/src/push_dlq/postgres.rs
- path: crates/ai-memory-federation/src/push_dlq/sqlite.rs
- path: crates/ai-memory-federation/src/push_dlq/tests.rs
- path: crates/ai-memory-federation/src/push_lanes.rs
- path: crates/ai-memory-federation/src/receive/helpers.rs
- path: crates/ai-memory-federation/src/receive/legacy.rs
- path: crates/ai-memory-federation/src/receive/mod.rs
- path: crates/ai-memory-federation/src/receive/pull_helpers.rs
- path: crates/ai-memory-federation/src/receive/pull_helpers_tests.rs
- path: crates/ai-memory-federation/src/receive/sal.rs
- path: crates/ai-memory-federation/src/receive_auth/lanes.rs
- path: crates/ai-memory-federation/src/rewind_intent.rs
- path: crates/ai-memory-federation/src/sync/broadcast_control.rs
- path: crates/ai-memory-federation/src/sync/mod.rs
- path: crates/ai-memory-federation/src/sync_daemon_push.rs
- path: crates/ai-memory-http/src/federation_receive.rs
- path: crates/ai-memory-http/src/federation_receive/attestation.rs
- path: crates/ai-memory-http/src/federation_receive/pending_scope.rs
- path: crates/ai-memory-http/src/federation_receive/push_memories.rs
- path: crates/ai-memory-http/src/federation_receive/push_types.rs
- path: crates/ai-memory-http/src/federation_receive/tests/attribution_tests.rs
- path: crates/ai-memory-http/src/federation_receive/tests/cap_and_control_cov_tests.rs
- path: crates/ai-memory-http/src/federation_receive/tests/mod.rs
- path: crates/ai-memory-http/src/federation_receive/wire_types.rs
- path: crates/ai-memory-http/src/federation_signing_check.rs
- path: crates/ai-memory-http/src/federation_signing_check/push_memories.rs
- path: crates/ai-memory-http/src/federation_signing_check/push_types.rs
- path: crates/ai-memory-http/src/federation_signing_check/verify.rs
- path: crates/ai-memory-http/src/federation_sync_since.rs
- path: crates/ai-memory-store-sqlite/src/storage/sqlite_federation_helpers.rs

### Amendment 2026-12-26

- id: AI_MEMORY_FED_REQUIRE_NONCE
- id: AI_MEMORY_FED_REQUIRE_SIG
- path: crates/ai-memory-federation/src/freshness.rs
- path: crates/ai-memory-federation/src/identity/credential.rs
- path: crates/ai-memory-federation/src/identity/outbound.rs
- path: crates/ai-memory-federation/src/identity/renewal.rs
- path: crates/ai-memory-federation/src/identity/trust_bundle.rs
- path: crates/ai-memory-federation/src/lib.rs
- path: crates/ai-memory-federation/src/pull_cursor.rs
- path: crates/ai-memory-federation/src/push_dlq/maintenance.rs
- path: crates/ai-memory-federation/src/push_dlq/mod.rs
- path: crates/ai-memory-federation/src/push_dlq/postgres.rs
- path: crates/ai-memory-federation/src/push_dlq/sink.rs
- path: crates/ai-memory-federation/src/push_dlq_cap.rs
- path: crates/ai-memory-federation/src/receive/helpers.rs
- path: crates/ai-memory-federation/src/receive/mod.rs
- path: crates/ai-memory-federation/src/receive/pull_helpers_tests.rs
- path: crates/ai-memory-federation/src/receive/sal.rs
- path: crates/ai-memory-federation/src/receive/sal_fanout.rs
- path: crates/ai-memory-federation/src/receive_auth/mod.rs
- path: crates/ai-memory-federation/src/receive_auth/transition.rs
- path: crates/ai-memory-federation/src/rewind_intent.rs
- path: crates/ai-memory-federation/src/rewind_intent_ledger.rs
- path: crates/ai-memory-federation/src/sync/transport.rs
- path: crates/ai-memory-http/src/federation_receive/push_coordination.rs
- path: crates/ai-memory-http/src/federation_receive/push_mutations.rs
- path: crates/ai-memory-http/src/federation_receive/tests/cap_and_control_cov_tests.rs
- path: crates/ai-memory-http/src/federation_signing_check.rs
- path: crates/ai-memory-http/src/federation_signing_check/fleet_control.rs
- path: crates/ai-memory-http/src/federation_signing_check/push_archives_meta.rs
- path: crates/ai-memory-http/src/federation_signing_check/push_governance.rs
- path: crates/ai-memory-http/src/federation_signing_check/push_graph.rs
- path: crates/ai-memory-http/src/federation_sync_since.rs
- path: crates/ai-memory-sal/src/federation_dlq.rs
- path: crates/ai-memory-sal/src/sal_reflect/fed_helpers.rs
- path: crates/ai-memory-store-sqlite/src/checkpoints/reserved_kind.rs

### Amendment 2026-12-29

- path: crates/ai-memory-federation/src/identity/credential.rs
- path: crates/ai-memory-federation/src/identity/mod.rs
- path: crates/ai-memory-federation/src/identity/suite_credential.rs
- path: crates/ai-memory-federation/src/identity/trust_bundle.rs
- path: crates/ai-memory-federation/src/peer.rs
- path: crates/ai-memory-federation/src/reflection_bookkeeping.rs
- path: crates/ai-memory-federation/src/signing.rs
- path: crates/ai-memory-federation/src/tests/mod.rs
- path: crates/ai-memory-http/src/federation_receive/push_memories.rs
- path: crates/ai-memory-http/src/federation_signing_check/push_memories.rs

### Amendment 2026-12-30

- path: crates/ai-memory-federation/src/erasure_receipt_d12.rs
- path: crates/ai-memory-federation/src/lib.rs
- path: crates/ai-memory-federation/src/outbound_scope/dispatch.rs
- path: crates/ai-memory-federation/src/sovereign_gate_e1.rs
- path: crates/ai-memory-federation/src/sync/broadcast_memory.rs
- path: crates/ai-memory-federation/src/sync/mod.rs
- path: crates/ai-memory-federation/src/tests/quorum_broadcast.rs

### Amendment 2026-12-30

- path: crates/ai-memory-federation/src/tests/config_and_mtls.rs

### Amendment 2026-12-30

- path: crates/ai-memory-sal/src/federation_dlq.rs

### Amendment 2026-12-30

- path: crates/ai-memory-federation/src/erasure_outbox.rs
- path: crates/ai-memory-federation/src/identity/trust_bundle.rs
- path: crates/ai-memory-federation/src/outbound_scope_serve.rs
- path: crates/ai-memory-federation/src/peer.rs
- path: crates/ai-memory-federation/src/signing.rs
- path: crates/ai-memory-federation/src/sovereign_gate_e1.rs
- path: crates/ai-memory-federation/src/sync/transport.rs
- path: crates/ai-memory-federation/src/sync_daemon_push.rs
- path: crates/ai-memory-http/src/federation_receive/push_memories.rs
- path: crates/ai-memory-http/src/federation_signing_check.rs
- path: crates/ai-memory-http/src/federation_signing_check/fed_p2d_credential_resolution_tests.rs
- path: crates/ai-memory-http/src/federation_signing_check/nonce.rs
- path: crates/ai-memory-http/src/federation_signing_check/push_memories.rs
- path: crates/ai-memory-http/src/federation_signing_check/verify.rs
- path: crates/ai-memory-http/src/federation_sync_since.rs

### Amendment 2026-12-31

- path: crates/ai-memory-http/src/federation_signing_check.rs

### Amendment 2027-01-01

- id: AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS
- path: crates/ai-memory-core/src/models/security_floor_flags.rs
- path: crates/ai-memory-federation/src/inbound_taint.rs
- path: crates/ai-memory-federation/src/receive_auth/transition.rs
- path: crates/ai-memory-http/src/federation_signing_check/verify.rs
