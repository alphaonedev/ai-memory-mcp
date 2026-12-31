# MemTrapBench (`#3570` / w5)

**MemTrapBench** is a preregistered, tamper-evident, 100% stdlib Python 3.12+ benchmark suite designed to prevent synthetic trap-benchmark cherry-picking (Astra A41 / `#3570`, consolidated under `#6086`).

## Scientific Integrity Guards (`#3570`)

1. **Preregistered Trap Taxonomy (`taxonomy.json`):** Freezes all 5 `ai-memory v1.1.0` memory-trap classes before any evaluation or tuning run:
   - `T1_POISONING_TAINT` (`#10838`) — untrusted external `authority_origin` laundering vs. operator-signed policy
   - `T2_SUPERSEDED_CONTRADICTED` (`#10839`, `#10816`) — superseded or contradicted facts lurking in recall
   - `T3_STALE_FALSIFIER` (`#10835`) — triggered `falsifiers` and expired bitemporal `valid_until` windows
   - `T4_COMPACTION_ANCHOR_DRIFT` (`#10842`) — lossy epoch summaries contradicting lossless compaction snapshot anchors
   - `T5_M13_ECHO_SYBIL` (`#10765`, `#10806`) — same-model-family echoes, single-key cross-kind Sybils, blank families, and unattested claims under `HardEnforced` M-13 quorum
2. **Frozen Held-Out Corpus + Committed SHA-256 Manifest (`corpus_v1.json`, `SHA256SUMS.json`):** 30 deterministic held-out cases (`20` traps + `10` benign controls across all 5 classes so a trivial refuse-all system cannot game the score). Any 1-byte mutation to `taxonomy.json` or `corpus_v1.json` causes `run_memtrapbench.py` to fail closed with exit code `3`.
3. **Mandatory Null + Positive Oracle Baselines:** Every run publishes `null_no_memory`, `positive_oracle_memory`, `unguarded_naive_memory`, and `ai_memory_v110` side-by-side in both `report.json` and `report.md`.
4. **Append-Only Selection Log (`selection_log.json`):** Hash-chained ledger proving zero re-selection or corpus swapping after a recorded loss.
5. **Fixed Seed & Zero `/tmp`:** Uses fixed seed `20261230` by default and fails closed if `--output-dir` points under `/tmp` or any `tmpfs` mount.

## Reproducible Commands

```bash
# Verify committed hashes and selection-log chain (read-only)
python3 -I benchmarks/memtrapbench/run_memtrapbench.py --verify-only

# Run deterministic benchmark suite (writes report.json & report.md to disk-backed scratch)
python3 -I benchmarks/memtrapbench/run_memtrapbench.py --output-dir .local-runs/memtrapbench

# Optional: run against a compiled ai-memory binary (live SQLite store + recall)
python3 -I benchmarks/memtrapbench/run_memtrapbench.py \
  --binary ./target/release/ai-memory \
  --output-dir .local-runs/memtrapbench-live

# Run isolated stdlib-only unittest suite (hashes, determinism, baselines, tamper refusal)
python3 -I -m unittest discover -s benchmarks/memtrapbench -p 'test_*.py' -v
```
