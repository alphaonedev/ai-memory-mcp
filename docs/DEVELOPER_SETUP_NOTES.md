# Developer setup notes

How-to and setup text relocated verbatim from the tracked `CLAUDE.md` so the always-read rules stay small (operator efficiency order E5, 2026-10-10). These are procedures, not rules; the rules that point here are in `CLAUDE.md`. Base text: `CLAUDE.md` at `9019c504d` (branch `fix/crossroads-1x3-promo6-ssh`).

## LSP setup (v0.7.0 — Claude Code rust-analyzer plugin)

Per the v0.7.0 SHIP campaign retrospective (Anthropic's "How Claude Code
works in large codebases" article, 2026-05-14): LSP is one of the
highest-leverage Claude Code investments for multi-language codebases.
It gives Claude symbol-precision navigation (`go-to-definition`,
`find-all-references`, `incoming-calls`, `workspace-symbol`) rather
than grep-and-read on ambiguous text matches.

Configured in [`.claude/settings.json`](.claude/settings.json) at v0.7.0
ship.

**One-time per-developer setup:**

```bash
rustup component add rust-analyzer
```

**Verification:**

Open this repo in Claude Code and ask: *"find all callers of
`forensic_sink_test_lock` in src/governance/audit.rs"*. The LSP path
returns the 4 indirect-caller test modules in milliseconds via
`findReferences`; the grep-and-read fallback walks 200k+ LOC reading
files until it finds them. Both work; the LSP path is ~50x faster and
symbol-precise (no false hits on identically-named items in different
crates).

**Caveats:**

- Initial workspace indexing on this 200k+ LOC + 600+ dep codebase
  takes 2-5 min; subsequent same-day sessions are warm.
- rust-analyzer can take 2-4 GB resident memory. On hosts with <16 GB
  free, expect indexing to fail under concurrent `cargo` + `llvm-cov`
  load (the v0.7.0 SHIP commit cycle exercised this — see #898 for the
  parallel sal-postgres llvm-cov OOM that documented the same memory
  ceiling).
- LSP is *complementary* to the ai-memory substrate, not redundant.
  LSP answers "where is this symbol used in the codebase as it exists
  right now?" — ai-memory answers "what did the prior session learn
  about this symbol's behavior?" Both are needed for engineering work
  that crosses time + space.

`rust-analyzer` is treated as a build-time tool, not a runtime
dependency of ai-memory itself. CI doesn't require it.

## CodeGraph setup (v0.7.0 — Claude Code MCP server)

Per the 2026-05-19/20 v0.7.0 ship-hardening cycle retrospective (issue #923):
**CodeGraph is the L1 structural-safety tool** in the AI-NHI development
workflow. It is **complementary to** rust-analyzer LSP (above), NOT a
replacement.

| Question shape | Tool |
|---|---|
| "Where is this exact symbol used right now?" | LSP (`findReferences`, ~50× faster than grep) |
| "What's the shape of the code? What calls what? What would break if I changed Z?" | CodeGraph (`codegraph_callers`, `codegraph_impact`, `codegraph_context`) |
| "What did the prior session learn about this symbol's behavior?" | ai-memory (`memory_recall`) |

**One-time per-developer setup:**

`codegraph install` writes `~/.claude.json`, `~/.claude/CLAUDE.md` and `~/.claude/settings.json`; `codegraph init -i` indexes into `.codegraph/codegraph.db` (about 63 MB for v0.7.0).

```bash
npm install -g @colbymchenry/codegraph
codegraph install
cd /path/to/ai-memory-mcp
codegraph init -i
```

The installer auto-writes a global `~/.claude/CLAUDE.md` instructing every
future Claude Code session to use the `codegraph_*` MCP tools by default;
no project-side changes are needed for the runtime priors.

**When CodeGraph would have saved cycles (v0.7.0 cases):**

- The 10-site `CallerContext::for_agent("<literal>")` hardcode sweep
  across `handlers/{recall,memories,links,memories_query,power,power_consolidation,kg,archive,admin,hook_subscribers,http}.rs` —
  one `codegraph_search` query vs. hours of iterative greps.
- Impact analysis when adding `headers: HeaderMap` to 8 handler entry
  points — `codegraph callers <fn>` would have confirmed every call
  site got the matching update.
- Handler-chain tracing for the `bucket_c_namespace_standards_enforce`
  and `pending_approve_missing_id_returns_404` test failures —
  `codegraph context` surfaced the route → handler → SAL → error-mapping
  chain in one query.

**What CodeGraph does NOT replace:**

- Semantic correctness review (e.g., "is this use of `for_admin`
  appropriate here?") — that's L2, a code-reviewer subagent invocation.
- Security review of business logic — also L2.
- Runtime / behavioral correctness — L3, `cargo test` against the
  scoped Docker stack at `infra/lan-parity-test/`.

**Caveats:**

- Index lag: the file watcher debounces ~500ms behind writes. Don't
  re-query immediately after editing a file in the same turn.
- Trust codegraph results: do NOT re-verify symbol lookups with grep.
  Grep is slower, less accurate, and wastes context.
- The `.codegraph/` directory is `.gitignore`'d (per-developer index;
  not committed).

**Allowlist-gated structural checks** (tracked under #923 D2):
`scripts/qc-codegraph-precheck.py` will run pre-PR + in CI to block
new `CallerContext::for_agent("<literal>")` sites outside the
allowlist + new `for_admin` privacy-bypass sites outside the allowlist
+ dangling callers after symbol removal. This is the **C8** orchestrator
safeguard (added to the C1–C7 set in §"Enforceable Orchestrator
Safeguards"); HARD-BLOCK on any violation.


## Checkout permissions: use umask 022 (#7281)

The deferred-audit spool guard (#2271) rejects any spool ancestor that is
group- or world-writable and not sticky, and the checkout root is an ancestor
of every `deferred_audit` test fixture. A checkout or `git worktree add` made
under umask 002 is mode 775, so `cargo test --features sal --lib deferred_audit`
cannot pass there. The fixtures now fail once with a message naming the path
and its mode instead of 34 opaque failures. Create checkouts under umask 022,
or run `chmod g-w <dir>` on the named directory. The production guard is
never relaxed for tests.

## Local coverage (matching CI's `coverage.yml`)

```bash
scripts/coverage.sh
```

Runs `cargo llvm-cov --features sal,sal-postgres --lib --tests --workspace
-- --test-threads=1` (byte-for-byte the same invocation as the "Generate
coverage JSON" step in `.github/workflows/coverage.yml`) followed by
`coverage/check-thresholds.sh`. The trailing `-- --test-threads=1` is
**required, not optional** (v0.8.0 #1709 SHIP-HARDEN): the `sal-postgres`
suite shares one `ai_memory_test` database with no per-test schema
isolation, so running it under llvm-cov WITHOUT serialising threads lets
two postgres-backed tests race on shared table/index locks and produces a
spurious local-only failure that never reproduces in CI (which already
serialises). Before `scripts/coverage.sh` existed this was a recurring
trap for anyone running `cargo llvm-cov` locally by hand and omitting the
flag. Point `AI_MEMORY_TEST_POSTGRES_URL` at a live PG16 instance (+ `age`
+ `vector` extensions) to exercise the postgres backend instead of having
those tests self-skip; pass `--no-threshold-check` to generate
`coverage/current.json` only.


## Self-hosted runner disk cap (#7160)

Self-hosted jobs reuse the checkout's persistent `target/`, so `target/debug/deps` grows without bound. The `check` job of `ci.yml` (every self-hosted leg: linux-fed and both macos-fed legs), `cert-postgres-age.yml` and `postgres-ignored.yml` therefore end with a step guarded by `if: always() && runner.environment == 'self-hosted'` (in `ci.yml` also `needs.classify.outputs.docs_only != 'true'`, so docs-only changes skip it) that runs `python3 scripts/ci-sweep-target.py --target target --max-bytes ${{ env.SELF_HOSTED_TARGET_CAP_BYTES }}`. The `shared_target` leg of `check` (linux-fed enterprise-fed, #7188) builds into its own per-runner `CARGO_TARGET_DIR` (`~/.cache/ai-memory-ci/cargo-target/<runner>`, outside the workspace, never touched by the #7188 prune step), so it runs `python3 scripts/ci-sweep-target.py --target "$CARGO_TARGET_DIR" --allow-root --within "$AI_MEMORY_CI_TARGET_ROOT" --lock "$AI_MEMORY_CI_TARGET_ROOT/.evict.lock" --max-bytes ...` instead (the leg's own directory, never the whole cache root, which is only the `--within` containment root; the step fails closed when either variable is unset). The leg sweeps its RESOLVED per-runner directory inside the RESOLVED cache root: the script resolves both with `realpath`, so a symlinked cache parent (e.g. a host where `~/.cache/ai-memory-ci` symlinks to a secondary data volume) is accepted by containment alone; the workspace `target` step runs on the legs that build in the workspace. `scripts/test/test_workflow_sweep_7160.py` pins both shapes, and the `classify` job of `ci.yml` runs it together with `scripts/test/test_ci_sweep_target.py` (step `Target sweep unit tests (#7160)`, ubuntu-latest, so the Linux-only `O_PATH` test executes). The script deletes the oldest-mtime top-level entries of `target/debug/{deps,incremental,build,.fingerprint}` until they total under the cap, refuses a target outside `$GITHUB_WORKSPACE` (exit 2, unless `--allow-root` for a node cron), and never follows symlinks. The cap is the workflow-level `env: SELF_HOSTED_TARGET_CAP_BYTES` (40 GiB = `42949672960`) at the top of each of the three workflows; raise or lower it there, in all three. The target is opened by one descriptor walk from `/` (each component, `debug` and each swept directory with `O_NOFOLLOW | O_DIRECTORY`, relative to its parent) and every scan and delete is relative to those handles, so a component swapped for a symlink before the open, after the scan or during removal is refused, not followed; every parent of the target must be searchable by the sweeping account (on Linux the parents are opened with `O_PATH`, so no read permission is needed; on macOS, which has no `O_PATH`, every parent of the target must also be readable, else nothing is swept and the exit is 4); `--allow-root` requires `--within <root>` (exit 5 without it, and `--within` alone is exit 5): the script resolves the target and the root and refuses (exit 2, naming both resolved paths) unless the resolved target is strictly inside the resolved root (not equal to it, never `/`), then walks the RESOLVED path with the descriptor walk above, so a symlink swapped in after the resolution still fails closed and a target that resolves outside the root (for example a symlink to a sibling directory) is refused. `--lock <file>` (only with `--allow-root`; the file must sit directly in the resolved `--within` root and is opened `O_NOFOLLOW`) takes the exclusive `flock` that the idle-target eviction of the per-runner cache root also uses (`<root>/.evict.lock`, #7219) for the duration of the sweep, so an eviction cannot move the target while it is swept; `--lock-timeout` is a finite number of seconds >= 0 (default 20; `0` is one attempt; `nan`, `inf` and negatives are exit 5). If the lock is not taken in time, or the lock file cannot be opened, the sweep is skipped and the exit is 0 (the always-run step stays green, the next job sweeps): one `::warning::` annotation on stdout (so the job page flags it) names the real cause: the contention timeout (`lock <path> not taken within <S> s (held by another process)`) carries no errno; an open failure carries `: <path> [Errno N] <strerror>` after one of `lock path is a symlink (not followed)`, `lock path is a directory`, `lock root is missing`, `lock root or file is not writable` or the fallback `lock file cannot be opened`; a failing flock reads `lock <path> cannot be taken: [Errno N] <strerror>`; the summary line then reads `sweep skipped (<reason>)`. A sweep that ran reports `lock_wait=<s> lock_held=<s>` on the summary line (0.00 without `--lock`; the lock is held for the walk and delete only), so the hold time can be compared with #7219's 60 s job-start wait. Paths with non-UTF-8 bytes print as backslash escapes, never a traceback. Also every printed path and reason is escaped for GitHub Actions command syntax (`%` prints as `%25`, CR as `%0D`, LF as `%0A`, in that order, so a name can never split a line or start a workflow command; ordinary names print unchanged): this covers the summary, the skip line, every refusal and warning on stdout and stderr, and the usage-error message. The sweep only ever reads or deletes top-level entries of `<target>/debug/{deps,incremental,build,.fingerprint}`, so the in-use marker (`<target>/.in-use`, beside `debug`), `<root>/.evict.lock` and the `<root>/.evicting-*` directories are never sweep entries. An unreadable directory or entry at any depth prints `warning: cannot read <path>` (or `cannot size` / `cannot remove`) on stderr and is skipped; the sweep continues and exits 0. A top-level entry that holds a directory the account cannot empty (unreadable, or read-only so its files cannot be unlinked) is detected during the sizing walk, before anything is deleted: it is kept whole, one `warning: cannot remove <entry>: ... entry kept whole` names it, and its bytes stay in `before=` and `after=`. The summary line is `before= after= removed= freed=` with `removed` the entries fully deleted and `freed` the bytes really unlinked (also when a removal fails midway). A top-level entry whose tree is deeper than 300 levels (`MAX_TREE_DEPTH`) is skipped whole: one `warning: cannot size <entry>: too deep to walk ... entry skipped` names it, it is never on the delete list, and none of it is deleted (a partly deleted cargo output is worse than an oversized one). Exit codes: 0 success, 2 refused path (target outside the workspace, symlinked `debug` or swept directory, a swept directory or any parent of it replaced before or after the scan, a target path component that is not a directory (`refused: <path> is not a directory`), an `--allow-root` target not strictly inside `--within`, or a `--lock` not directly inside the resolved `--within` root), 3 `--max-bytes` zero or negative, 4 nothing could be sized because every swept directory or entry was unreadable (this turns the always-run step red), 5 usage error (`EXIT_USAGE`: a missing, unknown or unparsable argument such as `--max-bytes abc` or an empty `--max-bytes`, `--allow-root` without `--within`, `--lock` without `--allow-root`, or a negative or non-finite `--lock-timeout`), distinct from the exit-2 refusal. Preview a sweep with `--dry-run`.


## Self-hosted runner TMPDIR purge (#7748)

Test scratch (sqlite databases with `-wal`/`-shm` sidecars, `ef-posture-audit-*` and cargo test trees) lands under the runner's `TMPDIR` (`_tmp`), and a failed, killed or cancelled job never reaches its own cleanup (84 GB per day on f1). Every self-hosted job (`check` in `ci.yml`, `cert-postgres-age.yml`, `postgres-ignored.yml`, `lifetime-tests` in `session-boot-lifetime.yml`) therefore runs `python3 scripts/ci/clean_job_tmpdir.py --apply` twice: step `Purge runner TMPDIR leftovers (#7748)` right after `actions/checkout` (this covers killed and cancelled jobs, because one job runs per runner at a time) and step `Purge runner TMPDIR leftovers (#7748) (post-job)` as the last step with `always()`. Both are guarded by `runner.environment == 'self-hosted'` and, on pull requests, same-repo only.

Node-side requirements (not in the repo): set `TMPDIR` in each runner's environment to a dedicated directory of at least three path components, and write the opt-in marker once with `touch <TMPDIR>/.ai-memory-ci-purgeable`. A TMPDIR without the marker, an unset or empty TMPDIR, a symlinked one, `/tmp`, `/private/tmp`, `/var/tmp`, anything under `/var/folders`, and the home directory or an ancestor of it are refused with one `::notice::` line and exit 0. The tool removes only top-level entries (never following a symlink), keeps the marker and the directory itself, and a failed removal is counted without failing the job. The path must be canonical (a trailing-slash symlink or `..` through a link is refused) and the tool runs on the realpath only. The optional `--older-than-minutes` flag (no workflow passes it) compares the top-level entry's own lstat mtime and never consults nested files, so a directory with fresh files inside but an old own mtime is still removed. Guards: `scripts/ci/tests/test_clean_job_tmpdir_7748.py`, `scripts/test/test_workflow_tmpdir_purge_7748.py` (the `classify` job runs it in step `Runner TMPDIR purge workflow pin (#7748)`).


## Dogfooding release branches

Every `release/v0.6.x.y` branch should be dogfooded by the maintainer for at least 24h before tag-cut so any migration / capability / wire-format regression surfaces in real use, not just CI. The script that does this on this node:

```bash
scripts/dogfood-rebuild.sh
```

What it does (idempotent — safe to re-run after every commit):
1. `cargo build --release`
2. Backs up the live MCP DB to `.local-runs/ai-memory-dogfood-test-<ts>.db`
3. Dry-runs migrations against the backup (proves v17→v18→v19 etc. round-trip cleanly on real data)
4. Re-points `/opt/homebrew/bin/ai-memory` → `target/release/ai-memory` (via `brew unlink` + symlink)
5. Lists running MCP processes that need a Claude Code restart to pick up the new binary

What it does NOT do:
- Touch the live DB (migrations only run when an actual ai-memory process opens it on the next MCP restart)
- Kill the running MCP (would self-DOS the in-flight Claude Code session)
- Bump `Cargo.toml` version (that's a tag-cut concern)

Reverting to the brew-managed binary: `brew link --overwrite ai-memory`.

## Reproducing the v0.7.0 recursive-learning primitive

`scripts/reproduce-recursive-learning.sh` is the self-contained end-to-end
demo for the v0.7.0 recursive-learning add-on (issue #655, Tasks 1-4
landed; Tasks 5-8 in flight on `feat/v0.7.0-recursive-learning`). It
builds the release binary, creates a fresh sqlite DB under
`.local-runs/repro-recursive-learning-<timestamp>/` (honoring the
project no-`/tmp` HARD RULE), inserts 3 sample memories, drives
`memory_reflect` over MCP stdio JSON-RPC up to the default depth cap
(3), and demonstrates the refusal at depth=4 with a clearly-formatted
`REFLECTION_DEPTH_EXCEEDED` verdict block. Idempotent (each run uses
a fresh timestamped subdir).

```bash
scripts/reproduce-recursive-learning.sh
# Set REPRO_KEEP_DB=1 to retain the demo DB for inspection after the run.
```

The full conceptual primer lives at `docs/RECURSIVE_LEARNING.md`; the
release-notes intro lives under `docs/v0.7.0/release-notes.md`
§"Substrate-native recursive refinement".

## Self-hosted runner host budget (#7188)

The `Check (linux-fed,enterprise-fed)` job compiles every integration test binary with
`--features sal-postgres`; an unshared per-checkout `target/` measured ~166 GiB. Each
labelled linux-fed runner now builds into its OWN `CARGO_TARGET_DIR`,
`~/.cache/ai-memory-ci/cargo-target/<runner name>` (root defined once in
`scripts/ci/shared_cargo_target.py`, which takes the name from `runner.name` and fails
closed on a missing or unsafe name). A target has exactly one writer, so one PR's build
can never replace a test binary another PR's job is about to run (cargo releases its
build lock before it executes test binaries; decided by 3-agent vote 6def5ab6, memory
023ed7e7-8650-424b-a5f7-2eb48573aa5f), and the runner reuses its target for its later
jobs, capped (#7160): the last step of the leg (`Sweep per-runner cargo target to the size
cap`) runs `scripts/ci-sweep-target.py` on that runner's directory after each job and
deletes the oldest-mtime build state until the target is under
`SELF_HOSTED_TARGET_CAP_BYTES` (40 GiB = `42949672960`, the workflow-level `env:` literal
of `ci.yml`), so later jobs rebuild whatever the sweep removed. The sweep targets the
RESOLVED per-runner directory and requires it strictly inside the RESOLVED cache root
(`--within "$AI_MEMORY_CI_TARGET_ROOT"`); this matters on hosts where `~/.cache/ai-memory-ci`
is a symlink to a secondary data volume. Jobs on different runners do not share compiled
output: each runner pays one cold build, and two runners hold two targets.

Size the host with:

    footprint = labelled-runners x (cap + one build's peak above the cap)
    labelled runners per host = floor((disk - fixed - lanes - headroom) / that per-runner footprint)

where `disk` is the root disk, `fixed` the non-CI usage (databases, services), `lanes`
the agent-lane cargo targets and `headroom` the free-space floor. The cap is 40 GiB; one
build can exceed it while it runs (~158 GiB measured after the debuginfo strip, a lower
bound: the unstripped comparison build was stopped past 215 GiB before it finished), and
the sweep brings the target back under the cap after the job.
Example, f2: 912 GiB disk - ~400 GiB fixed leaves ~512 GiB before lanes and headroom,
which holds about two per-runner targets; runners 3 and 4 stay unlabelled for that reason
(tracked in #7199, which also covers sccache or a larger disk). After each job
`scripts/ci/prune_runner_artifacts.py --protected-root` prunes stale scratch and never
touches the target root. Its separate eviction pass (#7199, below) removes a sibling
runner's target only when that target is idle: no fresh in-use marker, no recent write,
and, below the free-space floor, oldest first.

### linux-fed runner capacity budget (#7199)

decision: Option 1 (sccache) + Option 4 (idle-target eviction) over buying disk, because sccache is already installed and the external SSD already exists (operator directive fb58a3c8).

The cache filesystem must hold, with headroom:

    labelled_runners x per_runner_target (~165 GiB) + SCCACHE_CACHE_SIZE (50G) + FREE_FLOOR_GIB (200) <= cache filesystem size

Constants (named in code, change them there): `SCCACHE_CACHE_SIZE = "50G"` in `scripts/ci/sccache_env.py`; `IDLE_TARGET_DAYS = 7` and `FREE_FLOOR_GIB = 200` in `scripts/ci/prune_runner_artifacts.py`.

- sccache: on the Linux self-hosted legs the step `sccache build cache (#7199)` runs `scripts/ci/sccache_env.py`, which starts a dedicated CI sccache server on its own port (`SCCACHE_SERVER_PORT = 4227`, never the dev lanes' default-port server), exports `RUSTC_WRAPPER`, `SCCACHE_DIR` (`~/.cache/ai-memory-ci/sccache`), `SCCACHE_CACHE_SIZE`, `SCCACHE_ERROR_LOG` and `SCCACHE_SERVER_PORT`, and fails the job when `sccache` is not on PATH or the server reports any other cache location. A job-end step stops that server unless a sibling runner's job is still running. It needs `CARGO_INCREMENTAL=0` (set in the workflow env and in the runner `.env`). The hit rate is printed at the end of the job (`sccache hit-rate summary`).
- Eviction: after the post-job prune, `prune_runner_artifacts.py --evict-root` deletes other runners' target directories idle for more than `IDLE_TARGET_DAYS` and, while the filesystem has less than `FREE_FLOOR_GIB` free, the oldest remaining other targets. A target is evicted only when idle: the per-runner target step writes an in-use marker (`.in-use`, expires after `IN_USE_MARKER_MAX_AGE_SECS` = 6 h so a crashed job cannot pin it) that the post-job prune clears, and a target written within `BUSY_MTIME_MINUTES` (30) is also kept. It never touches the running runner's target, a symlink, or any root other than `~/.cache/ai-memory-ci/cargo-target`; an unmet floor prints a `::warning::` line.
- f2 layout: `~/.cache/ai-memory-ci` is a symlink to a directory on the 1.8 TB external SSD mount (1.2 TB free when moved), so the cargo targets and the sccache directory share that disk: four labelled runners need about 4 x 165 + 50 + 200 = 910 GiB.
- Postgres workflows draw on either node (#8174): `postgres-ignored.yml` and `cert-postgres-age.yml` use `runs-on: [self-hosted, fed]`; the label `fed` is on every runner of both nodes (f2 linux-fed, f1 macos-fed), so their load is no longer counted only against the f2 budget above. On macOS they self-heal the hand-built AGE install with `scripts/ci/ensure-age-extension.py` before `CREATE EXTENSION`, the same branch `ci.yml` takes. Pinned by `scripts/ci/tests/test_pg_workflows_fed_label_8174.py`.
- Relabel a runner once the budget allows: re-add the `linux-fed` label to the next unlabelled runner (f2-linux-fed-3, then -4) only when `df -BG ~/.cache/ai-memory-ci/` shows free space of at least `FREE_FLOOR_GIB` plus one more per-runner target after the new runner's first cold build; relabel one runner at a time and watch the first job's sccache hit rate and free space before the next.

## macos-fed AGE build: certified commit c6b043d plus 06ce678d (#9927, #9929, #9965)

The macos-fed node carries the same certified triple as the Linux node (operator 618908f7):
PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 0.8.7. Apache AGE 1.7.0, built from upstream
PG19 branch commit c6b043d plus upstream fix commit 06ce678d (apache/age#2581) (not a tagged
Apache release; upstream has no 1.7.0 release for PostgreSQL 19). The checkout is checked with
`git rev-parse HEAD` against `AGE_SOURCE_COMMIT` in `deploy/docker-1461/provision/lib.sh`, and
the one fix is applied by the same applier the Linux images run,
`deploy/docker-1461/provision/apply_age_patch.py`. It reads `AGE_PATCH_FILE`,
`AGE_PATCH_SHA256`, `AGE_PATCH_UPSTREAM_COMMIT` and `AGE_PATCHED_FILE_SHA256` from that SSOT
and exits non-zero on any other source commit, patch bytes or patched result, or when the
`IsTransactionState()` guard is absent after the build (#9965). Without the fix the build leaks
a lock under `shared_preload_libraries = 'age'` (the apache/age#2580 failure described in the
build record below).

**Build (on the macos-fed node).** From the repository root, with `$AGE` an empty
node-local directory:

    git init -q "$AGE" && git -C "$AGE" remote add origin https://github.com/apache/age.git
    git -C "$AGE" fetch -q --depth 1 origin c6b043d1c8f4909331b9080d6640b487782fc958
    git -C "$AGE" checkout -q --detach FETCH_HEAD
    python3.12 deploy/docker-1461/provision/apply_age_patch.py \
        --ssot deploy/docker-1461/provision/lib.sh --src "$AGE"
    nice -n 19 make -C "$AGE" -j4 PG_CONFIG=/opt/homebrew/opt/postgresql@19/bin/pg_config \
        BISON=/opt/homebrew/opt/bison/bin/bison FLEX=/opt/homebrew/opt/flex/bin/flex
    python3.12 deploy/docker-1461/provision/apply_age_patch.py \
        --ssot deploy/docker-1461/provision/lib.sh --src "$AGE" --verify

The helper
`ensure-age-extension.py` restores AGE only when its `MANIFEST_SOURCE_COMMIT` equals that
pin and exits 2 otherwise; #9929 rebuilds AGE on the node and re-pins `MANIFEST` and
`MANIFEST_SOURCE_COMMIT`. Until then the `Check (macos-fed,enterprise-fed)` job is red. The
record of the earlier node build follows.

<!-- tier-history: begin (macos-fed AGE 1.8.0 build record, superseded by #9929) -->
### Earlier build: 1.8.0 + apache/age 06ce678d (#7162, #8282)

The `Check (macos-fed,enterprise-fed)` job runs against a native PostgreSQL 18
(Homebrew `postgresql@18`) with Apache AGE in `shared_preload_libraries`. Stock AGE
1.8.0 carries apache/age#2580: on the `ROLLBACK` of a failed transaction, after the
shared-invalidation queue overflowed, its `post_parse_analyze` hook reads
`pg_extension` while the transaction is aborting, PostgreSQL logs
`ERROR: ResourceOwnerEnlarge called after release started`, the fast-path locks
taken by that read leak into the backend's `PGPROC`, and every later backend that
reuses that `PGPROC` fails at connect with
`FATAL: failed to re-find shared lock object` until the server is restarted. In CI
this shows as `connect: BackendUnavailable { backend: "postgres", detail: "connect:
error returned from database: failed to re-find shared lock object" }` on the lib
tests that open a fresh pool. Upstream fixed it in apache/age commit
`06ce678d74210539705c77e2dc7c9fa861e2a331` (PR #2581): `is_age_extension_exists()`
returns early when `!IsTransactionState()`. No 1.8.x release carries it, so the
macos-fed node runs its own build.

**Build (on the macos-fed node).** From a clone of `apache/age`:

    git checkout -b f1-1.8.0-06ce678d origin/release/PG18/1.8.0
    git cherry-pick 06ce678d74210539705c77e2dc7c9fa861e2a331
    # bison 3.8 reports the grammar's %name-prefix / %pure-parser as deprecated;
    # the Makefile's -Werror for the cypher_gram.c rule has to become
    # -Wno-error=deprecated -Wno-error=other for the build to finish.
    nice -n 19 make -j4 PG_CONFIG=/opt/homebrew/opt/postgresql@18/bin/pg_config \
        BISON=/opt/homebrew/opt/bison/bin/bison FLEX=/opt/homebrew/opt/flex/bin/flex

Stage the result in a NEW node-local directory named after the upstream commit,
`<pg-age-stack>/age-1.8.0-<commit>/{lib/age.dylib, share/age.control,
share/age--1.8.0.sql, share/age--1.7.0--1.8.0.sql, share/age--1.6.0--1.7.0.sql}`
(files 0644, the dylib 0755, dirs 0755, owned by the runner uid, never group- or
world-writable, no symlinks; the SQL files are unchanged by the patch, copy them
from the previous directory). Then retire the previous directory by renaming it
out of the helper's default path (`age-1.8.0.retired-8282` on the macos-fed node):
the self-heal installs whatever its `MANIFEST` pins from the directory its
`DEFAULT_AGE_DIR` names, so a source directory that still holds the stock bytes
lets every job whose checked-out helper still pins stock put the defect back on
disk.

**Fail closed (decided 2026-10-29).** The stock source directory on the macos-fed
node was retired on 2026-10-29 (renamed `age-1.8.0.retired-8282`) by conductor
decision, 3-agent vote (6def5ab6) 3-0: 31 minutes after the patched library was
installed, the `Configure enterprise-fed tier` step of a job whose helper still
pinned stock rewrote the stock `age.dylib` onto disk, and one unplanned restart of
the tier, which five runner slots share, would have reproduced the leak. The
consequences are by design:

- A head whose helper still pins the stock sha exits 2 on this node and its
  `Check (macos-fed,enterprise-fed)` row is red: `age source incomplete: ... is
  missing` when its `DEFAULT_AGE_DIR` is the retired stock dir, or `age source
  rejected: <dir>/lib/age.dylib does not match its pinned sha256` when it is the
  `06ce678d` dir (the pin comparison in `read_source`; `REFUSED_SHAS` is consulted
  for source and installed digests, not for the pin). That red is attributed to
  issue 8282 until the head carries this change.
- Once this change is on the chain every `refs/pull/N/merge` ref carries the new
  pin. Re-runs of older workflow runs keep their old merge sha and stay red by
  design: rebase the branch instead of retrying the run.
- `REFUSED_SHAS` in the helper names the stock dylib digest. Two cases, in the
  order the helper checks them: (1) an INSTALLED file whose digest is refused is
  never healthy (`installed_ok`), so the helper reinstalls it from the pinned
  source and exits 0; (2) a SOURCE file whose digest is refused is rejected by
  name, `age source rejected: <path> refused: stock apache/age 1.8.0 carries
  issue 2580 (issue 8282)`, exit 2, nothing written, even when a `MANIFEST` pins
  it (`read_source`).

**Pin rule.** `scripts/ci/ensure-age-extension.py` installs the five files its
`MANIFEST` pins, on every enterprise-fed job, whenever the installed bytes differ.
The pin is therefore the authority on which library the tier runs: a pin on the
stock 1.8.0 bytes (`8ecfc082...`) reinstalls the #2580 defect over a patched
library, which is exactly how #8282 followed the #7162 fix (the helper restored
stock on 2026-10-22, the next tier restart on 2026-10-25 loaded it, and the
connect failures were back on 2026-10-28). Every AGE rebuild changes, in one
commit, the `age.dylib` pin, `DEFAULT_AGE_DIR` and `REFUSED_SHAS` (the superseded
dylib digest joins it) in the helper, the matching assertions in
`scripts/test/test_ensure_age_extension_6161.py`, and this section.

**Install and restart.** Never copy over the installed `age.dylib` in place while
the postmaster has it mapped: an in-place overwrite changes the pages under the
running backends. Install by a same-directory temp file plus rename (what the
helper does), or run the helper from a checkout that carries the new pin. Remove
any leftover `age.dylib.new` first: `cp` writes through a symlink at the
destination name. The `shasum` output must equal the `age.dylib` pin in the
helper before the `mv`. The command lines carry no trailing comments: the
node's interactive shell is zsh 5.9 without `interactivecomments`, so a pasted
`# ...` becomes operands of the command (for `rm -f`, file names to delete).

    rm -f <pkglibdir>/age.dylib.new
    cp <pg-age-stack>/age-1.8.0-<commit>/lib/age.dylib <pkglibdir>/age.dylib.new
    chmod 0755 <pkglibdir>/age.dylib.new
    shasum -a 256 <pkglibdir>/age.dylib.new
    mv <pkglibdir>/age.dylib.new <pkglibdir>/age.dylib

`<pkglibdir>` is `pg_config --pkglibdir`; keep the old library next to it under a
suffix if a reproduction needs it. The mandatory check, BEFORE the restart and
again AFTER it: `shasum -a 256 <pkglibdir>/age.dylib` must equal the `age.dylib`
pin in `scripts/ci/ensure-age-extension.py`. Never restart on a mismatch; restore
the pinned file first. Then, when no enterprise-fed job is running on any runner
slot of the node:

    launchctl kickstart -k gui/<uid>/dev.alphaone.pg-age-stack

A `SIGHUP` is not enough: a library in `shared_preload_libraries` is loaded once by
the postmaster. Verify `select extversion from pg_extension where extname='age'`
(1.8.0), repeat the sha check, and watch that the server log stays free of both
messages above. `lsof -p <postmaster pid>` proves only that the postmaster maps a
file at that path; stock and patched share the path, so it cannot tell them apart
and the sha check is the test.

**Reproduction (same scenario as the CI failure, on a throwaway cluster).** Start a
scratch cluster with `shared_preload_libraries = 'age'` and a `dynamic_library_path`
that names the library under test first; in session A run `BEGIN; SELECT 1/0;`,
`SIGSTOP` its backend, create and drop 1000 tables from session B, `SIGCONT` A and
run `ROLLBACK;` in A; then open fresh connections while B takes
`LOCK TABLE pg_extension IN SHARE MODE`. Stock AGE: `ROLLBACK` fails with the
`ResourceOwnerEnlarge` error and a fresh backend dies with
`FATAL: failed to re-find shared lock object`. Patched AGE: `ROLLBACK` succeeds and
every connection works.
<!-- tier-history: end -->
