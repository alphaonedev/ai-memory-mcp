---
layout: doc
---
# ai-memory Engineering Standards

> Authoritative reference for all development, testing, security, and release processes.
> Maintained by AlphaOne LLC. All contributors and AI agents must follow these standards.
> In case of conflict with CONTRIBUTING.md, this document takes precedence.
>
> **AI agents** must additionally follow [`AI_DEVELOPER_WORKFLOW.md`](AI_DEVELOPER_WORKFLOW.html)
> (operational steps) and [`AI_DEVELOPER_GOVERNANCE.md`](AI_DEVELOPER_GOVERNANCE.html)
> (policy boundaries). The Governance standard takes precedence over this document
> only on matters of AI participation; this document remains authoritative for
> code, test, security, and release.

---

## 1. Development Standards

### 1.1 Repository

| Repo | Purpose | Branches |
|------|---------|----------|
| `alphaonedev/ai-memory-mcp` | Single source of truth | `main` (production), `develop` (active development) |

There is no separate development repo. `ai-memory-mcp-dev` is archived.

### 1.2 Branch Strategy

- `main` — production releases, protected branch, requires owner approval
- `develop` — active development, all PRs target this branch
- Feature/fix branches created from `develop` (e.g., `feature/batch-import`, `fix/ttl-overflow`)
- Maintainers merge `develop` into `main` when cutting a release
- `CHANGELOG.md` has no union merge driver (removed in #8583: GitHub never honoured it and the local union merges produced duplicated bullets); conflicts are resolved by hand with the normal three-way markers, and before landing `git merge-tree --write-tree <tip> <head>` must exit 0 with no `CONFLICT` line and `python3 -I scripts/ci/check_migrated_doc_gates.py --check changelog_no_duplicate_bullets_8583` must pass

### 1.3 Branch Protection (main)

| Rule | Enforcement |
|------|-------------|
| Direct pushes | Blocked — PRs required |
| Approving reviews | **0 required** — single-authority model: no second account can supply one and self-approval is forbidden. `CODEOWNERS` (`* @alphaonedev`) is a routing marker, not a gate. See `AI_DEVELOPER_GOVERNANCE.md` §5.0. |
| Stale review dismissal | Inert — no approving review is required, so none can become stale (§5.0). Freshness is enforced via branch-up-to-date (`strict`). |
| CI status checks | the four self-hosted 2x2 `Check (…-fed, …)` legs (`linux-fed`/`macos-fed` × `sqlite`/`enterprise-fed`) + the lint/feature-gate contexts must pass |
| Branch up-to-date | Required before merge |
| Force pushes | Blocked |
| Branch deletion | Blocked |

No code reaches `main` outside the single authority: `@alphaonedev` (and the AI-NHI agents acting under it) merges every change, gated by the three-layer review model — per-PR AI review + security audit, per-PR CI/`enforce_admins`, and the independent per-release operator review at tag-cut — **not** by an independent per-PR approving review (`AI_DEVELOPER_GOVERNANCE.md` §5.0).

PRs to `develop` do not require owner approval but must pass all CI checks (fmt, clippy pedantic, tests).

### 1.4 Code Style

- **Rust 1.98+** minimum supported version (MSRV, pinned in `Cargo.toml`; project-standard toolchain `1.100.1` in `rust-toolchain.toml`).
- **`cargo fmt`** is mandatory. CI enforces via `cargo fmt --check`. Always run before committing.
- **`cargo clippy`** with pedantic:
  ```
  cargo clippy -- -D warnings -D clippy::all -D clippy::pedantic
  ```
  Zero warnings. If a pedantic lint requires `#[allow(clippy::...)]`, it must be justified in the PR description.
- **SPDX headers** required on all source files. Use the year of file creation:
  ```rust
  // Copyright <YEAR> AlphaOne LLC
  // SPDX-License-Identifier: Apache-2.0
  ```
- No new production `unwrap()` calls. Use `?`, `.map_err()`, `unwrap_or_default()`, or match expressions.
- All SQL queries must use parameterized queries (`params![]`). No string interpolation in SQL.
- FTS5 input sanitized via `sanitize_fts_query()`.

### 1.5 Commit Messages

Format:
```
<type>: <short summary>

<optional body explaining the change in more detail>
```

Types: `feat`, `fix`, `docs`, `style`, `refactor`, `test`, `chore`, `perf`.

- Reference issues: `Closes #52`
- AI-generated commits include: `Co-Authored-By: Claude Opus 4.6 (1M context) <noreply@anthropic.com>`

### 1.6 PR Requirements

Every PR must pass these gates before merge:

| Gate | Requirement |
|------|-------------|
| `cargo fmt --check` | Clean |
| `cargo clippy -- -D warnings -D clippy::all -D clippy::pedantic` | Zero warnings |
| `AI_MEMORY_NO_CONFIG=1 cargo test` | All passing, 0 failures |
| `cargo audit` | 0 vulnerabilities (warnings acceptable if transitive) |
| `scripts/check-vendor-literals.sh` | Zero violations — vendor-monoculture + `SECS_PER_*` magic-number HARD-BLOCK ([#1200](https://github.com/alphaonedev/ai-memory-mcp/pull/1200)) |
| `scripts/qc-codegraph-precheck.py` | Zero violations — C8 caller-context allowlist + structural-drift HARD-BLOCK ([#923](https://github.com/alphaonedev/ai-memory-mcp/issues/923)) |
| `scripts/check-l3-boundary.sh` | Zero violations — L3-boundary perma-ban HARD-BLOCK (§25.3 S5 / RQ-10, [#1853](https://github.com/alphaonedev/ai-memory-mcp/issues/1853)) |
| `scripts/check-hardcoded-literals.sh` | Zero violations — hardcoded-literal duplication ratchet (pm-v3.1) |
| `scripts/check-docs-vs-ssot.sh` | Zero violations — docs-vs-SSOT drift HARD-BLOCK (operator directive 2026-05-31) |
| `scripts/check-cloud-init-ascii.sh` | Zero violations — cloud-init template ASCII-only HARD-BLOCK ([#1880](https://github.com/alphaonedev/ai-memory-mcp/issues/1880)) |
| Functional test | All categories pass (maintainer performs during review) |
| Security review | 0 ship-blocking findings (maintainer performs during review) |
| Documentation sync | Test counts and tool counts updated in all docs |
| CLA | Signed (see [CLA.md](../CLA.md)) |

Contributors are responsible for the first ten gates (four cargo + six
script gates wired into `.github/workflows/c8-precheck.yml` — see
[docs/reference/CODE_STYLE.md §"Lint gates (issue #1174 PR10)"](reference/CODE_STYLE.md)). Maintainers perform the
functional test, security review, and documentation sync verification during PR review.

---

### 1.7 Scripts are Python; production components are Rust (#3831)

**GA standard, operator ruling 2026-09-19. Forward-looking.**

New tooling — setup, configuration, diagnostics, audits, one-shot analysis — is
written in **Python**. New production components are written in **Rust**. No new
shell scripts.

The rule is forward-looking by design. The existing shell is **not**
rewritten — 47 top-level `scripts/*.sh` (66 including subdirectories), of
which 30 are `check-*.sh` gates and 29 are named by a workflow (counted at
`f4ab2eb6d`). They are measured, proven
and load-bearing, and churning them would spend real risk for no customer
value. A gate that works is not a defect. Leave it alone.

What the rule prevents is the next one. Shell accumulates silent failure modes
that Python surfaces: unquoted expansion, `$?` captured after the wrong
command, a pipeline whose exit status is the last stage rather than the failing
one, arithmetic that stringifies.

**One** of the three instrument defects found on 2026-09-19 was exactly this
class: [#3825](https://github.com/alphaonedev/ai-memory-mcp/issues/3825)
reported `basename`'s exit status instead of the gate's, because `$?` was read
after a command substitution. Being precise about that matters, because the
other two were not shell's fault —
[#3837](https://github.com/alphaonedev/ai-memory-mcp/issues/3837) is cargo
fingerprint semantics and
[#3843](https://github.com/alphaonedev/ai-memory-mcp/issues/3843) is
feature-flag derivation, and a Python driver issuing the same cargo commands
would have produced the same 72-byte log and the same `running 0 tests`.
Claiming all three would overstate the case for this rule in a document whose
next section is about not overstating cases. What is true and sufficient: the
audit that found #3843 was written in Python precisely so that it could be
trusted.

Where a task genuinely is a two-line binary invocation, shell is still the
honest tool — but it belongs inside an existing script or a workflow step, not
as a new file.


## 2. Test Standards

### 2.1 cargo test

- **Environment:** `AI_MEMORY_NO_CONFIG=1` to prevent config interference
- **Platforms:** Must pass on both `ubuntu-latest` and `macos-latest`
- **Result:** 0 failures required

```bash
AI_MEMORY_NO_CONFIG=1 cargo test
```

### 2.2 Full Pre-PR Verification

Contributors must run all ten before submitting (four cargo gates plus
the six script gates — the two introduced by
[#1200](https://github.com/alphaonedev/ai-memory-mcp/pull/1200) for the
substrate-canonical-discipline campaign, and the four added since):

```bash
cargo fmt --check
cargo clippy -- -D warnings -D clippy::all -D clippy::pedantic
AI_MEMORY_NO_CONFIG=1 cargo test
cargo audit
scripts/check-vendor-literals.sh        # vendor-monoculture + SECS_PER_* HARD-BLOCK (#1200)
scripts/qc-codegraph-precheck.py        # C8 caller-context allowlist + structural drift (#923)
scripts/check-l3-boundary.sh            # L3-boundary perma-ban HARD-BLOCK (§25.3 S5 / RQ-10, #1853)
scripts/check-hardcoded-literals.sh     # hardcoded-literal duplication ratchet (pm-v3.1)
scripts/check-docs-vs-ssot.sh           # docs-vs-SSOT drift HARD-BLOCK (operator directive 2026-05-31)
scripts/check-cloud-init-ascii.sh       # cloud-init template ASCII-only HARD-BLOCK (#1880)
```

### 2.3 Full Spectrum Functional Test

Run against the compiled binary via CLI. Covers all 26 CLI commands with edge cases. When adding a new command, add a corresponding row to this table.

| Category | Tests | Scope |
|----------|:-----:|-------|
| Version | 2 | `--version`, `-V` |
| Store | 7 | Multiple tiers, namespaces, tags, priorities, content flag |
| Get | 2 | By ID, non-existent UUID |
| Update | 6 | Content, priority, tags, title, tier downgrade, expires_at |
| List | 5 | All, namespace, tier, limit, tags filters |
| Recall | 5 | Keyword, namespace, limit, empty, cross-namespace |
| Search | 3 | Keyword, namespace, special characters |
| Promote | 3 | Mid-to-long, expires_at cleared, already-long |
| Link | 3 | related_to, derived_from, get links |
| Namespaces | 1 | List with counts |
| Stats | 3 | Total count, db_size, links count |
| Consolidate | 2 | Merge + verify, originals deleted |
| Resolve | 1 | Contradiction resolution |
| Forget | 1 | Bulk delete by namespace |
| GC | 2 | Removes expired, preserves long-tier |
| Export/Import | 2 | JSON roundtrip, count match |
| Delete | 1 | Hard delete + not-found verification |
| Edge cases | 7+ | Unicode, FTS injection, priority/confidence bounds, large content |

### 2.4 Memory & TTL Test Protocol

15-20 tests covering the memory lifecycle:

| Area | Tests |
|------|-------|
| Tier TTL assignment | Short ~6h, mid ~7d, long=none |
| Custom overrides | `--ttl-secs`, `--expires-at` |
| GC behavior | Removes expired, preserves non-expired, archives before deletion |
| TTL refresh on recall | Short: rolling +1h window. Mid: +1d extension |
| No access-driven promotion | Access past the historical `PROMOTION_THRESHOLD` leaves tier and priority unchanged (Boids item 1) |
| Tier protection | Downgrade silently blocked, upgrades allowed |
| Upsert semantics | Duplicate title preserves higher tier |

### 2.5 Pass/Fail Criteria

- **Pass:** Test produces expected result.
- **Acceptable known behavior:** TTL refresh on recall sets `expires_at = now + extend_secs` (rolling window). When recalled shortly after creation, this can be earlier than the initial TTL. This is by-design, not a bug.
- **Ship-blocking fail:** Any functional test failure not documented as by-design.

### 2.6 Test Count Documentation Locations

When test counts change, update ALL of these:

| File | Instances |
|------|:---------:|
| `README.md` | 1 |
| `CLAUDE.md` | 1 |
| `docs/ADMIN_GUIDE.md` | 2 |
| `docs/DEVELOPER_GUIDE.md` | 1 |
| `docs/index.html` | 2 |

MCP tool count in:

| File | Instances |
|------|:---------:|
| `README.md` | 1 |
| `docs/DEVELOPER_GUIDE.md` | 2 |
| `docs/USER_GUIDE.md` | 1 |

### 2.7 QUAL-10 module-size ceilings (lockstep)

`tests/qual_10_module_size_ceiling.rs` is the SSOT. A production
module may not grow past its row without a **same-commit** ceiling
bump and a dated rationale comment. Thresholds rise for justified
growth; they do not fall below a measured size (ratchet). These are
test-gate numbers, not `config.toml` keys — there is no `[qual]`
section.

[#3587](https://github.com/alphaonedev/ai-memory-mcp/issues/3587) U5a
(2026-09-10, swarm anti-drift scaffolding, no behaviour) lockstep:

| Module | Was | Now | Why (U5a comment) |
|---|---|---|---|
| `src/storage/mod.rs` | 34_000 | **35_200** | Room for U1 `archive_as_superseded` + U2 consumers. Measured 33_848 at the bump (152 headroom under 34_000 — audit-C F12). #3297 re-MEASURED **34_014** on 1880b1cc (`wc -l`; ceiling unchanged). |
| `src/config.rs` | 15_120 | **15_500** | Room for U3 `[curator]` stale-ruling keys + U1 `[autonomy]` propose. Measured 15_028 (92 headroom under 15_120). #3297 re-MEASURED **15_213** on 1880b1cc (`wc -l`; ceiling unchanged). |
| `src/cli/install.rs` | 3_600 | **3_900** | Room for U4 `--hook capture` + Codex capture leg. Measured 3_558 (42 headroom under 3_600). #3297 re-MEASURED **3_715** on 1880b1cc (`wc -l`; ceiling unchanged). |

QUAL-6 stays **132** (`tests/qual_6_7_legacy_error_type_ceiling.rs`).
U5a also landed `crate::models::field_names::RULING_KEY` (`"ruling_key"`)
as a string SSOT; it does **not** join the preserved-keys set and does
not change any write path (that is unit U1).

Pointer from the config reference:
[`CONFIG_SCHEMA.md`](CONFIG_SCHEMA.html) §"Quality-gate module-size
ceilings".

---

### 2.8 Gate legs must be non-vacuous, and the ordering rule (#3825, #3837, #3843)

**A gate row that measured nothing is not a result.** Three instrument defects
on 2026-09-19 all had the same shape: a leg reported success having checked,
linted, or tested nothing at all, and the green was read as evidence.

- [#3825](https://github.com/alphaonedev/ai-memory-mcp/issues/3825) — the
  driver captured `$?` *after* a command substitution, so a script row reported
  `basename`'s exit status rather than the gate's. A failing gate read as green.
- [#3837](https://github.com/alphaonedev/ai-memory-mcp/issues/3837) — a clippy
  leg whose target directory had just been warmed by `cargo test` finished in
  under two seconds with a 72-byte log and exit 0, having checked nothing.
  Cargo saw fresh fingerprints and did no work. That vacuous green is how a
  red tip walked past a gate table.
- [#3843](https://github.com/alphaonedev/ai-memory-mcp/issues/3843) — the
  driver ran every derived integration binary under `--features sal`, but the
  crate-gated `#![cfg(feature = "sal-postgres")]` files in `tests/` compile to
  an **empty crate** without it — 132 such files at `2fe8b0ac5` where the
  defect was found, 121 at `f4ab2eb6d`; a measurement is bound to its tree.
  36 rows across six tables reported
  `EXIT 0` on `running 0 tests`. The federation namespace-confinement pins on
  Postgres had never been measured.

#### The ordering rule

**Lint before test, or give each leg its own target directory.** A `cargo
clippy` leg that runs after `cargo test` in the same target directory may find
every fingerprint fresh and do no work. Either order the legs so linting
happens first, or isolate them with `CARGO_TARGET_DIR`. A leg that must run
after a test run has to force the work — `cargo clean -p ai-memory` before the
leg is the blunt, reliable form.

#### What a leg must prove about itself

Every gate leg asserts its own non-vacuity, and the assertion is part of the
leg, not a thing a reviewer remembers to check:

- A **clippy** leg whose log lacks `Checking ai-memory` did not check the
  crate. Refuse it, whatever its exit status.
- A **test** leg with no `test result:` line, or whose every `running N tests`
  reads zero, ran nothing. Refuse it.
- A **skip is not a pass.** A crate-gated Postgres binary with no
  `AI_MEMORY_TEST_POSTGRES_URL` available compiles, runs, self-skips and exits
  zero. It must report as skipped, never as green. A test row therefore has
  **three** outcomes, not two.
- Capture the exit status **first**, before any command substitution can
  overwrite it.

#### Measurements must be reproducible

A figure that changes between runs is not a measurement, and it is the subtlest
member of this family: a vacuous gate at least reports the same wrong thing
every time, while a measurement contaminated by the clock reports a slightly
different right-looking thing every time.

A budget or ceiling pinned against rendered output containing **observed
latencies, timestamps, or durations** varies run to run by the width of those
values. Pin a fixed value in the fixture so the figure is the same integer on
every run and every host, and say in a comment beside it why the value is
fixed — the next person will want to make the test more realistic, and the
comment is what stops them.

#### Fixing a gate

A gate fix must prove the gate still catches its target: replay the known-bad
input and show it is refused, **and** pair that with an allowed-path control
showing a healthy input still passes. A refusal pin with no allowed-path
control pins nothing, and neither does a pin that cannot fail.


## 3. Security Review Standards

### 3.1 Automated (CI)

- **`cargo audit`** runs on every push to `main` and on every PR. Scans `Cargo.lock` for known vulnerabilities.
- 0 vulnerabilities required. Warnings for transitive unmaintained crates are acceptable if not exploitable.

### 3.2 Manual Security Review Checklist

Every patch/release must be reviewed against these 10 areas:

| # | Area | What to Check |
|---|------|---------------|
| 1 | SQL injection | All queries use `params![]` parameterization |
| 2 | `validate_id()` coverage | Every MCP handler and CLI command accepting an ID calls `validate_id()` at entry |
| 3 | Command injection | No `std::process::Command` in production code |
| 4 | Path traversal | File paths use `PathBuf::join()` safely |
| 5 | `unwrap()` calls | Zero new production `unwrap()` — use `?` or `.map_err()` |
| 6 | Error message leakage | Only expose tier names and IDs, not internal state or stack traces. On the MCP surface every tool error string is rendered by the ONE funnel `crate::mcp::error_text::mcp_error_text` (#3713): a driver / `std::io` / codec `Display` never reaches the caller (it is logged for the operator under the `mcp.tool.error` target and rendered as its class constant); an own-vocabulary refusal riding an `anyhow` chain gets a typed root via `crate::errors::refusal` / `invalid_input` so it passes through verbatim. Gate 7 (`scripts/check-foreign-text-to-caller.py`) enforces this mechanically |
| 7 | Race conditions | Check embedding regen, HNSW updates, consolidate paths |
| 8 | Auth/authz | HTTP API requires `--auth-token` for non-localhost access |
| 9 | Data in logs | Only UUIDs, error messages, GC counts; no user content |
| 10 | CORS | Strict hostname check with required separator |

### 3.3 Severity Classification

| Severity | Definition | Action |
|----------|-----------|--------|
| **Critical** | Data loss, crash, injection, remote exploit | Ship-blocking. Fix before release. |
| **High** | Exploitable with local access, data exposure | Ship-blocking. Fix before release. |
| **Medium** | Defense-in-depth gap with existing fallback | Should fix. May ship with documented timeline. |
| **Low** | Cosmetic, non-exploitable edge case | Acceptable. Fix if convenient. |

---

## 4. Release Standards

### 4.1 Version Numbering

- Format: `MAJOR.MINOR.PATCH-patch.N` in `Cargo.toml` (e.g., `0.5.4-patch.4`)
- Git tag format: `vMAJOR.MINOR.PATCH.N` (e.g., `v0.5.4.4`)
- Binary reports: `ai-memory MAJOR.MINOR.PATCH-patch.N`

### 4.2 Release Process

1. Merge `develop` into `main` via PR (owner approval required)
2. Ensure all gates pass locally:
   ```bash
   cargo fmt
   cargo clippy -- -D warnings -D clippy::all -D clippy::pedantic
   AI_MEMORY_NO_CONFIG=1 cargo test
   cargo audit
   ```
3. Push tag `v{VERSION}` to `main`
4. CI pipeline triggers automatically:
   - Check phase (fmt, clippy pedantic, test, audit, build) on ubuntu + macos
   - Release phase: 5 platform binaries + `.deb`/`.rpm` packages
   - Docker: push to GHCR (`ghcr.io/alphaonedev/ai-memory:VERSION` + `:latest`)
   - COPR: Fedora COPR upload (`alpha-one-ai/ai-memory`)
5. Verify: `gh release view v{VERSION} --repo alphaonedev/ai-memory-mcp`
6. Update Homebrew tap (manual): `alphaonedev/homebrew-tap` — download platform tarballs, compute SHA256 hashes, update `Formula/ai-memory.rb`

### 4.3 Documentation Sync

Before tagging a release:

- [ ] `CHANGELOG.md` has entry for this version with all fixes
- [ ] Test counts updated in 7 locations (see Section 2.6)
- [ ] MCP tool counts updated in 4 locations (see Section 2.6)
- [ ] `Cargo.toml` version matches the tag
- [ ] All new source files have SPDX headers
- [ ] Homebrew tap updated (`alphaonedev/homebrew-tap`) with new SHA256 hashes

### 4.4 Post-Release

- Install release binary on node from GitHub Releases (not `cargo install`)
- Verify: `ai-memory --version`
- Store release memory in ai-memory for session recall

---

## 5. Legal & Licensing

| Item | Status |
|------|--------|
| License | Apache License, Version 2.0 |
| Patent grant | Apache 2.0 Section 3 (contributor patent grant) |
| Patent retaliation | Apache 2.0 Section 3 (attacker loses license) |
| CLA | Required for all contributors ([CLA.md](../CLA.md)) |
| OIN membership | Active (AlphaOne LLC, 3,900+ member cross-license) |
| SPDX headers | Required on all source files: `// SPDX-License-Identifier: Apache-2.0` |
| NOTICE file | Required per Apache 2.0 Section 4(d) |

---

## 6. Key References

| Reference | Location |
|-----------|----------|
| CI/CD workflow | `.github/workflows/ci.yml` |
| Branch protection | GitHub repo settings + required-context SSOT (`scripts/qc-allowlists/required-contexts-release.txt`). `.github/CODEOWNERS` is a routing marker, not an enforced gate (§5.0). |
| Contributing guide | `CONTRIBUTING.md` |
| AI Developer Workflow | `docs/AI_DEVELOPER_WORKFLOW.md` |
| AI Developer Governance Standard | `docs/AI_DEVELOPER_GOVERNANCE.md` |
| Zero Shipped Defects policy | section 8 of this document |
| CLA | `CLA.md` |
| LICENSE | `LICENSE` |
| NOTICE | `NOTICE` |
| CHANGELOG | `CHANGELOG.md` |
| Roadmap | `ROADMAP.md` |
| Install guide | `docs/INSTALL.md` |
| User guide | `docs/USER_GUIDE.md` |
| Developer guide | `docs/DEVELOPER_GUIDE.md` |
| Admin guide | `docs/ADMIN_GUIDE.md` |
| OIN agreement | `OIN_LICENSE_AGREEMENT.pdf` |
| Homebrew tap | `alphaonedev/homebrew-tap` (separate repo) |

---

## 7. Autonomous Campaign Workflow

When development is driven by an autonomous Claude Code campaign (the
`campaign` Python harness at
`alphaonedev/agentic-mem-labs/tools/campaign/`, Apache 2.0 © AlphaOne
LLC), every standard in §1–§6 still applies. The campaign agent runs
with `--dangerously-skip-permissions` and merge authority on a single
release branch only; the constraints below are baked into every
iteration's prompt and survive `bypassPermissions`.

### 7.1 Hard rules under campaign

| Rule | Enforcement |
|------|-------------|
| Push/merge into `main` or `develop` | Forbidden — agent uses a designated `release/vX.Y.Z` branch only |
| Push/merge into any other `release/*` branch | Forbidden |
| `git push --force` / `--force-with-lease` | Forbidden |
| `v*` tags | Forbidden — releases are the human's job |
| `gh release create/edit` | Forbidden |
| `gh workflow run` | Forbidden — no manual CI triggers from the agent |
| Edits to `.github/workflows/release*.yml` | Forbidden |
| `cargo publish` / `npm publish` | Forbidden |
| Edits to charter doc or any `strategy/`, `the-standard/`, `relocated-from-public*/` paths | Forbidden |
| `git config --global` / `~/.gitconfig` mutation | Forbidden |
| `gh auth` reconfigure / token rotation | Forbidden |
| Writes to `/etc`, `/usr`, `/System`, `/Library`, `~/.aws`, `~/.ssh`, `~/.config/gh`, `.credentials.json` | Forbidden |
| Rewriting or deleting past iteration audit reports on the `campaign-log` branch | Forbidden — append-only |

### 7.2 Per-iteration loop (8 steps)

The agent's prompt requires every iteration to execute, in order:

1. **Load memories** — recall 3 targeted queries + list recent in the
   campaign's namespace (see §7.4)
2. **Read** charter + last iteration report
3. **Inspect** repo state (`git fetch` / `status` / `log`)
4. **Pick** exactly one unblocked charter item
5. **Implement** on `campaign/<slug>` feature branch → cargo fmt →
   `cargo clippy --all-targets -- -D warnings` → `cargo test --all` →
   signed commit → push → `gh pr create` → `gh pr merge --squash --delete-branch`
6. **Record** decisions to memory throughout (not only at the end)
7. **Write** iteration report markdown using the fixed template
8. **Commit + push** the report on the dedicated `campaign-log/vX.Y.Z`
   branch of the charter repo (append-only audit)

### 7.3 Quality gates (identical to non-campaign work)

- Tests must pass before push (`AI_MEMORY_NO_CONFIG=1 cargo test --all`)
- `cargo fmt --check` clean
- `cargo clippy --all-targets -- -D warnings -D clippy::all -D clippy::pedantic` clean
- No `unwrap()` in non-test code without an explicit invariant comment
- Conventional commit messages
- One logical change per dev-repo commit
- All commits SSH-signed (`commit.gpgsign=true`, ed25519)
- SPDX headers on new source files

### 7.4 Memory namespace convention (load-bearing)

**Each campaign owns one ai-memory namespace named after the campaign**
(e.g. `campaign-v063` for the v0.6.3 grand-slam campaign). The
namespace is the campaign's **complete operating context** AND its
**historical audit artifact**:

| Memory category | Tier | Tags | Lifetime |
|---|---|---|---|
| Campaign overview / scope / hard rules | `long` | `campaign,scope,charter` | Permanent |
| Approvals — what is allowed/forbidden | `long` | `campaign,approvals` | Permanent |
| Code quality standards | `long` | `campaign,quality,standards` | Permanent |
| Engineering Standards alignment | `long` | `campaign,standards,alignment` | Permanent |
| Open-issues snapshot at campaign start | `long` | `campaign,issues,snapshot` | Permanent (historical) |
| Per-iteration summary (one entry per iter) | `long` | `campaign,iteration` | Permanent (audit) |
| Decisions / rationale | `long` | `campaign,decision` | Permanent |
| Blockers + how resolved | `long` | `campaign,blocker` | Permanent |
| Out-of-charter ideas (deferred) | `mid` | `future,deferred` | 7 days unless promoted |

**Rule:** every campaign memory is namespace-scoped to that campaign's
name. After the campaign ends, the namespace is the canonical historical
reference for "what got built, why, and in what order." Future campaigns
do not share namespaces.

Discoverable via:

```bash
ai-memory --db ~/.claude/ai-memory.db list   --namespace campaign-v063
ai-memory --db ~/.claude/ai-memory.db recall --namespace campaign-v063 "what task was last shipped"
```

### 7.5 Living snapshot — open issues & PRs (charter context)

The campaign agent reads this section at iter 1 of every new campaign
to seed scope. Maintainers refresh it when a campaign is created or
when issue/PR triage is done. **Most recent snapshot — 2026-04-25:**

```
Open issues (alphaonedev/ai-memory-mcp)
  #355  chore(deps): rustls-pemfile 2.2.0 unmaintained (RUSTSEC-2025-0134) — transitive via axum-server [low]
  #331  v0.7 red-team P3 polish punchlist (rollup) [enhancement,low]
  #318  MCP stdio tool dispatch writes bypass federation fanout coordinator [bug,high]
  #311  feat(v0.6.0.1): targeted memory share — CLI + MCP tool for point-to-point sync by ID/namespace/last-N [enhancement]
  #239  [P2] /sync/since allows full DB dump for any valid mTLS peer (red-team #230) [docs,med,security]
  #238  [P2] Body-claimed sender_agent_id not attested to mTLS cert (red-team #230) [enh,med,security]
  #228  v0.8: end-to-end memory encryption (X25519 + ChaCha20-Poly1305) — Layer 3 peer-mesh crypto [enhancement]
  #224  Phase 3: Memory Sharing & Sync — design + decomposition (v0.8.0; foundation lands v0.6.0 GA) [enhancement]

Open PRs (against develop)
  #330  feat(msrv,ppa): Ubuntu 26.04 Resolute Raccoon as sole PPA target; rustc 1.91 MSRV
  #285  feat: Layer 2b attested sender_agent_id primitives (v0.7)
  #253  docs: scaffold Docusaurus documentation site (#252)
```

The campaign's mandate is the charter, not the open-issues backlog —
but the agent must consult this list when picking tasks to avoid
duplicating in-flight work.

### 7.6 Operator surface (campaign harness CLI)

```
campaign preflight        # 8 health checks
campaign install          # 24x7 launchd daemon (renders plist from live Config)
campaign install --force  # bootout existing + re-install (use after env changes)
campaign service-status   # human-readable status with drift detection
campaign watch            # live TUI of newest iter log (auto-rotates)
campaign status           # pid / branch / iter count
campaign stop             # kill-switch + drain + SIGTERM/SIGKILL
campaign uninstall        # bootout (optionally --remove-plist)
```

Pause without uninstalling: `touch <state-dir>/kill-switch`. Resume:
`rm <state-dir>/kill-switch`. The `KeepAlive PathState` watcher in the
LaunchAgent plist toggles the daemon's run-state automatically.

Full operator guide:
[`alphaonedev/agentic-mem-labs/tools/campaign/README.md`](https://github.com/alphaonedev/agentic-mem-labs/blob/main/tools/campaign/README.md)
(Apache 2.0 © AlphaOne LLC).

---

## 8. Zero Shipped Defects (operator policy, 2026-10-24)

Zero defects on first write is not a promise anyone can keep. Zero defects
SHIPPED is a process property, and this section is that process. It binds
every agent and every PR into the chain and release branches. Each rule names
its check.

- **R1. Prove before claiming.** Every fix lands with a red-first regression
  test that fails on the pre-fix code and passes on the fix. The PR body quotes
  the red result line at base and the green line at tip. No proof, no landing
  (ties to C4). Check: both result lines present in the PR body.
- **R2. Two independent reviews before landing.** A change to `src/`
  (non-test), the SDKs, Dockerfiles, `deploy/`, migrations or
  `.github/workflows` needs an exact-head code review and a separate
  exact-head security review, both LAND. Test-only, docs-only and
  Python-tooling PRs take one code review with the security lens folded in.
  Every finding is filed (umbrella-aware) and fixed, or explicitly waived in
  writing, before merge. Check: the verdict files name the PR head SHA.
- **R3. Fix by class, then lock the class.** A finding that shares a root cause
  or fix surface with others is tracked as an umbrella. The umbrella closes
  only when a root-cause fix AND a ratchet guard (a checker, invariant test or
  gate that fails if the class returns) have landed. Landed example:
  `scripts/ci/check_pg_isolate_invariants.py` (#8167 / #6383 class). For the
  #8168 env-mutation class the landed guard today is arm (d) of
  `scripts/check-test-env-lock.sh`, and the ratchet checker lands with PR
  #7349, so that class is not yet locked while #8168 is open. Check: the
  umbrella close comment links both the fix and the guard.
- **R4. Honest CI.** A red check is never rerun to pass without first
  classifying it: PR-caused, known class with an umbrella item, or new class
  with a new item filed. A rerun is allowed only for a superseded run, a
  queued-job expiry, or a classified known class whose fix PR is named in the
  rerun note. Shared-state test infrastructure runs isolated by default
  (per-binary Postgres isolation on the enterprise-fed tier; kill switch
  `CI_PG_ISOLATE_OFF`). Check: every rerun carries a classification note.
- **R5. Land on evidence, close with a URL.** A PR lands only on green required
  checks plus LAND verdicts. Every linked issue is closed with a comment that
  cites the merge SHA, the retest evidence line and the review verdict file,
  and the close-comment URL is reported (C2). Check: the URL resolves.
- **R6. Hold the line.** The open-defect count may rise only from newly
  discovered defects, never from regressions of a locked class. A regression of
  a locked class is a HIGH, reopens the umbrella and blocks the carrier until
  the guard is strengthened. Check: the umbrella state after each landing.
- **`Base:` line convention.** The `Base: <full SHA>` line on every lane
  commit names the chain tip the conductor passed to the lane at dispatch time
  (the parent's HEAD at spawn, per the worktree-discipline rule), not the
  commit's own git parent. On a multi-round PR every round carries the chain
  tip current at its dispatch. A `Base:` SHA that is not an ancestor of the
  head is therefore expected and is not a finding; reviewers check that the
  lane's base is not stale, not that it matches the parent commit. The line is
  never rewritten after push (no force-push).

**Done definition for a release.** Every milestone issue is closed with a URL,
every required check is green on the release tip, and the dashboard gates are
all green. The operator alone cuts the tag.
