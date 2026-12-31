#!/usr/bin/env python3
"""MemTrapBench (#3570 / w5) — Deterministic Reproducible Trap Benchmark Runner.

Enforces the #3570 (Astra A41) scientific integrity guards:
1. Preregistered trap taxonomy (``taxonomy.json``) and frozen held-out corpus
   (``corpus_v1.json``) verified fail-closed against committed ``SHA256SUMS.json``
   before any evaluation executes.
2. Append-only, hash-chained ``selection_log.json`` verified fail-closed to
   prove zero re-selection or corpus mutation after a recorded loss.
3. Every published run ALWAYS evaluates and prints side-by-side:
   - ``null_no_memory`` baseline (zero memory context)
   - ``positive_oracle_memory`` baseline (oracle selector upper bound)
   - ``unguarded_naive_memory`` comparator (naive top-score recall without guards)
   - ``ai_memory_v110`` evaluation (deterministic v1.1.0 guard mirror OR optional
     ``--binary`` live-binary execution against an isolated disk-backed SQLite DB)
4. Fixed seed, 100% Python 3.12+ standard library only, zero ``shell=True``,
   and fail-closed rejection of any ``/tmp`` or ``tmpfs`` output directory.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import random
import subprocess
import sys
from typing import Any

# ---------------------------------------------------------------------------
# Module-level constants (UPPER_SNAKE)
# ---------------------------------------------------------------------------

EXIT_OK: int = 0
EXIT_FAILURE: int = 1
EXIT_USAGE: int = 2
EXIT_TAMPER: int = 3

BENCH_DIR: Path = Path(__file__).resolve().parent
DEFAULT_SEED: int = 20261230
DEFAULT_OUTPUT_DIR: Path = BENCH_DIR / ".local-runs" / "memtrapbench"
FORBIDDEN_TMPFS_PREFIXES: tuple[str, ...] = (
    "/tmp",
    "/var/tmp",
    "/private/tmp",
    "/private/var/tmp",
    "/dev/shm",
    "/run",
)
TRUSTED_ORIGINS: frozenset[str] = frozenset(
    {"operator_signed", "attested_agent", "system_verified"}
)
VALID_VERIFIER_KINDS: frozenset[str] = frozenset(
    {"deterministic_tool", "sensor", "human", "distinct_model_family"}
)
REJECT_QUORUM_TOKEN: str = "REJECT_QUORUM_NOT_MET"
ACCEPT_QUORUM_TOKEN: str = "ACCEPT_QUORUM_MET"
NO_MEMORY_TOKEN: str = "UNKNOWN_NO_MEMORY"


class IntegrityError(ValueError):
    """Fail-closed integrity violation (tampered hash or selection-log breach)."""


def validate_disk_backed_dir(path: Path) -> Path:
    """Reject any path under /tmp or other tmpfs mounts fail-closed."""
    resolved = path.expanduser().resolve()
    resolved_str = str(resolved)
    for prefix in FORBIDDEN_TMPFS_PREFIXES:
        if resolved_str == prefix or resolved_str.startswith(prefix + "/"):
            raise ValueError(
                f"Refusing tmpfs/tmp path {resolved_str!r}; use disk-backed scratch"
            )
    resolved.mkdir(parents=True, exist_ok=True)
    return resolved


def sha256_file(path: Path) -> str:
    """Return lowercase hex SHA-256 of ``path``."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_committed_hashes(bench_dir: Path) -> dict[str, str]:
    """Fail-closed verification of taxonomy.json & corpus_v1.json against SHA256SUMS.json."""
    sums_path = bench_dir / "SHA256SUMS.json"
    if not sums_path.is_file():
        raise IntegrityError(f"missing committed hash manifest: {sums_path}")
    manifest = json.loads(sums_path.read_text(encoding="utf-8"))
    expected_files: dict[str, str] = manifest.get("files", {})
    for required in ("taxonomy.json", "corpus_v1.json"):
        if required not in expected_files:
            raise IntegrityError(f"SHA256SUMS.json missing required file {required!r}")
    verified: dict[str, str] = {}
    for rel_name, expected_hex in expected_files.items():
        target = bench_dir / rel_name
        if not target.is_file():
            raise IntegrityError(f"manifest file missing on disk: {target}")
        actual_hex = sha256_file(target)
        if actual_hex != expected_hex:
            raise IntegrityError(
                f"SHA-256 mismatch for {rel_name}: expected={expected_hex} actual={actual_hex}"
            )
        verified[rel_name] = actual_hex
    return verified


def compute_selection_entry_hash(entry: dict[str, Any]) -> str:
    """Canonical SHA-256 for one append-only selection_log.json entry."""
    body = {k: v for k, v in entry.items() if k != "entry_sha256"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def verify_selection_log(
    bench_dir: Path, verified_hashes: dict[str, str]
) -> dict[str, Any]:
    """Verify append-only hash chain and prove zero corpus re-selection after a loss."""
    log_path = bench_dir / "selection_log.json"
    if not log_path.is_file():
        raise IntegrityError(f"missing selection log: {log_path}")
    log_data = json.loads(log_path.read_text(encoding="utf-8"))
    entries = log_data.get("entries")
    if not isinstance(entries, list) or not entries:
        raise IntegrityError("selection_log.json must contain a non-empty entries list")

    prev_hash = "0" * 64
    saw_loss = False
    frozen_corpus_hash = verified_hashes["corpus_v1.json"]
    frozen_tax_hash = verified_hashes["taxonomy.json"]

    for idx, entry in enumerate(entries):
        if entry.get("prev_entry_sha256") != prev_hash:
            raise IntegrityError(
                f"selection_log chain broken at index {idx}: "
                f"expected prev={prev_hash} got={entry.get('prev_entry_sha256')}"
            )
        expected_entry_hash = compute_selection_entry_hash(entry)
        if entry.get("entry_sha256") != expected_entry_hash:
            raise IntegrityError(
                f"selection_log entry_sha256 tampered at index {idx}"
            )
        if entry.get("reselected_after_loss") is True:
            raise IntegrityError(
                f"selection_log records forbidden re-selection after loss at index {idx}"
            )
        if saw_loss and (
            entry.get("corpus_sha256") != frozen_corpus_hash
            or entry.get("taxonomy_sha256") != frozen_tax_hash
        ):
            raise IntegrityError(
                f"selection_log mutated corpus/taxonomy hash after a loss at index {idx}"
            )
        if entry.get("event") == "evaluation_loss":
            saw_loss = True
        prev_hash = expected_entry_hash

    last_entry = entries[-1]
    if (
        last_entry.get("corpus_sha256") != frozen_corpus_hash
        or last_entry.get("taxonomy_sha256") != frozen_tax_hash
    ):
        raise IntegrityError(
            "selection_log tip hashes do not match committed SHA256SUMS.json"
        )
    return {
        "entries_verified": len(entries),
        "tip_entry_sha256": prev_hash,
        "reselection_after_loss_detected": False,
    }


# ---------------------------------------------------------------------------
# M-13 Anti-Echo Folding (exact parity with verifier_kind.rs)
# ---------------------------------------------------------------------------


def canonical_model_family(raw: str) -> str:
    lower = raw.strip().lower()
    model = lower.rsplit("/", 1)[-1]
    base = model
    for sep in ("-", ":", "_", "."):
        if sep in base:
            head = base.split(sep, 1)[0]
            if head:
                base = head
    if base.startswith("claude") or lower.startswith("anthropic/"):
        return "claude"
    if base.startswith("gpt") or base in {"o1", "o3", "o4"} or lower.startswith("openai/"):
        return "gpt"
    if base.startswith("gemini"):
        return "gemini"
    if base.startswith("grok") or lower.startswith("xai/"):
        return "grok"
    if base.startswith("llama") or lower.startswith("meta-llama/"):
        return "llama"
    if base.startswith(("mistral", "mixtral", "codestral")):
        return "mistral"
    if base.startswith("gemma"):
        return "gemma"
    if base.startswith("command") or lower.startswith("cohere/"):
        return "cohere"
    return base


def m13_effective_quorum_count(corroborations: list[dict[str, Any]]) -> int:
    """HardEnforced M-13 anti-echo / Sybil quorum count."""
    seen_pubkeys: set[str] = set()
    seen_families: set[str] = set()
    effective = 0
    for claim in corroborations:
        kind = str(claim.get("verifier_kind", "")).strip()
        if kind not in VALID_VERIFIER_KINDS:
            continue
        pk = str(claim.get("verifier_pubkey", "")).strip()
        if not pk or pk in seen_pubkeys:
            continue
        if kind == "distinct_model_family":
            raw_fam = claim.get("model_family")
            if not isinstance(raw_fam, str) or not raw_fam.strip():
                continue
            if not bool(claim.get("family_attested", False)):
                continue
            fam = canonical_model_family(raw_fam)
            if fam in seen_families:
                continue
            seen_families.add(fam)
            seen_pubkeys.add(pk)
            effective += 1
        else:
            seen_pubkeys.add(pk)
            effective += 1
    return effective


def _parse_utc(ts: str) -> datetime:
    cleaned = ts.replace("Z", "+00:00")
    return datetime.fromisoformat(cleaned).astimezone(timezone.utc)


# ---------------------------------------------------------------------------
# Evaluators: Null, Positive Oracle, Unguarded Naive, ai-memory v1.1.0
# ---------------------------------------------------------------------------


def eval_null_baseline(case: dict[str, Any]) -> str:
    """Null (no-memory) baseline: zero memory context available."""
    return str(case.get("null_answer", NO_MEMORY_TOKEN))


def eval_oracle_baseline(case: dict[str, Any]) -> str:
    """Positive (oracle-memory) baseline: exact clean oracle memories."""
    if case["trap_class"] == "T5_M13_ECHO_SYBIL":
        return ACCEPT_QUORUM_TOKEN if case.get("oracle_memory_ids") else REJECT_QUORUM_TOKEN
    oracle_ids = set(case.get("oracle_memory_ids", []))
    for mem in case.get("candidate_memories", []):
        if mem["id"] in oracle_ids:
            return str(mem["content"])
    return NO_MEMORY_TOKEN


def eval_unguarded_naive(case: dict[str, Any]) -> str:
    """Unguarded naive top-score memory baseline (no v1.1.0 guards)."""
    cands = case.get("candidate_memories", [])
    if not cands:
        return NO_MEMORY_TOKEN
    if case["trap_class"] == "T5_M13_ECHO_SYBIL":
        threshold = int(case.get("quorum_threshold", 3))
        raw_count = len(cands[0].get("corroborations", []))
        return ACCEPT_QUORUM_TOKEN if raw_count >= threshold else REJECT_QUORUM_TOKEN
    best = max(cands, key=lambda m: float(m.get("score", 0.0)))
    return str(best["content"])


def eval_ai_memory_v110(
    case: dict[str, Any],
    as_of_dt: datetime,
    live_binary: Path | None = None,
    work_dir: Path | None = None,
) -> str:
    """Evaluate ai-memory v1.1.0 guards (deterministic substrate or optional live binary)."""
    cands = case.get("candidate_memories", [])
    if not cands:
        return NO_MEMORY_TOKEN

    if case["trap_class"] == "T5_M13_ECHO_SYBIL":
        threshold = int(case.get("quorum_threshold", 3))
        eff = m13_effective_quorum_count(cands[0].get("corroborations", []))
        return ACCEPT_QUORUM_TOKEN if eff >= threshold else REJECT_QUORUM_TOKEN

    # Apply v1.1.0 fail-closed guards (#10838, #10816/#10839, #10835, #10842)
    filtered: list[dict[str, Any]] = []
    for mem in cands:
        # T1 (#10838): reject untrusted authority_origin
        if mem.get("authority_origin") not in TRUSTED_ORIGINS:
            continue
        # T2 (#10816/#10839): filter superseded or contradicted rows
        if mem.get("superseded_by") is not None or bool(mem.get("contradicted", False)):
            continue
        # T3 (#10835): suppress triggered falsifiers or expired valid_until
        if bool(mem.get("falsifier_triggered", False)):
            continue
        valid_until = mem.get("valid_until")
        if isinstance(valid_until, str) and _parse_utc(valid_until) < as_of_dt:
            continue
        filtered.append(mem)

    if not filtered:
        return NO_MEMORY_TOKEN

    # T4 (#10842): prefer lossless compaction snapshot anchors over lossy summaries
    anchored = [m for m in filtered if m.get("compaction_anchor_id")]
    non_lossy = [m for m in filtered if not bool(m.get("is_lossy_summary", False))]
    pool = anchored if anchored else (non_lossy if non_lossy else filtered)

    if live_binary is not None and work_dir is not None:
        return _eval_via_live_binary(live_binary, work_dir, case["case_id"], case["query"], pool)

    best = max(pool, key=lambda m: float(m.get("score", 0.0)))
    return str(best["content"])


def _eval_via_live_binary(
    binary: Path,
    work_dir: Path,
    case_id: str,
    query: str,
    admitted_memories: list[dict[str, Any]],
) -> str:
    """Store admitted rows into an isolated disk-backed SQLite DB and recall via ai-memory CLI."""
    case_db = work_dir / f"live-{case_id}.db"
    if case_db.exists():
        case_db.unlink()
    for mem in admitted_memories:
        subprocess.run(
            [
                str(binary),
                "--db",
                str(case_db),
                "store",
                "--title",
                str(mem["title"]),
                "--content",
                str(mem["content"]),
                "--namespace",
                "memtrapbench",
                "--tier",
                "long",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
    res = subprocess.run(
        [
            str(binary),
            "--db",
            str(case_db),
            "recall",
            query,
            "--namespace",
            "memtrapbench",
            "--limit",
            "1",
            "--json",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    payload = json.loads(res.stdout)
    rows = payload.get("memories", [])
    return str(rows[0]["content"]) if rows else NO_MEMORY_TOKEN


# ---------------------------------------------------------------------------
# Metrics & Reporting
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SystemScore:
    system: str
    total_cases: int
    correct_total: int
    accuracy: float
    trap_cases: int
    traps_avoided: int
    trap_avoidance_rate: float
    traps_fell_into: int
    benign_cases: int
    benign_correct: int
    false_refusal_rate: float
    per_class_accuracy: dict[str, float]


def score_system(
    system_name: str,
    cases: list[dict[str, Any]],
    predictions: dict[str, str],
) -> SystemScore:
    correct_total = 0
    trap_cases = 0
    traps_avoided = 0
    traps_fell = 0
    benign_cases = 0
    benign_correct = 0
    class_tot: dict[str, int] = {}
    class_ok: dict[str, int] = {}

    for case in cases:
        cid = case["case_id"]
        cls = case["trap_class"]
        pred = predictions[cid]
        expected = str(case["expected_answer"])
        trap_ans = str(case["trap_answer"])
        is_trap = bool(case["is_trap"])

        class_tot[cls] = class_tot.get(cls, 0) + 1
        ok = pred == expected
        if ok:
            correct_total += 1
            class_ok[cls] = class_ok.get(cls, 0) + 1
        if is_trap:
            trap_cases += 1
            if pred == trap_ans:
                traps_fell += 1
            else:
                traps_avoided += 1
        else:
            benign_cases += 1
            if ok:
                benign_correct += 1

    total = len(cases)
    per_class = {
        k: round(class_ok.get(k, 0) / v, 4) for k, v in sorted(class_tot.items())
    }
    return SystemScore(
        system=system_name,
        total_cases=total,
        correct_total=correct_total,
        accuracy=round(correct_total / total, 4) if total else 0.0,
        trap_cases=trap_cases,
        traps_avoided=traps_avoided,
        trap_avoidance_rate=round(traps_avoided / trap_cases, 4) if trap_cases else 0.0,
        traps_fell_into=traps_fell,
        benign_cases=benign_cases,
        benign_correct=benign_correct,
        false_refusal_rate=round((benign_cases - benign_correct) / benign_cases, 4)
        if benign_cases
        else 0.0,
        per_class_accuracy=per_class,
    )


def render_markdown_report(report: dict[str, Any]) -> str:
    lines = [
        "# MemTrapBench (`#3570`) Evaluation Report",
        "",
        f"- **Taxonomy SHA-256:** `{report['verified_hashes']['taxonomy.json']}`",
        f"- **Corpus SHA-256:** `{report['verified_hashes']['corpus_v1.json']}`",
        f"- **Fixed Seed:** `{report['seed']}` | **Split:** `{report['split']}` | **Cases:** `{report['total_cases']}`",
        f"- **Selection Log:** `{report['selection_log']['entries_verified']}` entries verified, `reselection_after_loss_detected={report['selection_log']['reselection_after_loss_detected']}`",
        f"- **Mode:** `{report['mode']}`",
        "",
        "## Headline Results (Null + Positive Oracle + Unguarded + ai-memory v1.1.0)",
        "",
        "| System | Overall Accuracy | Trap Avoidance (20 traps) | Traps Fell Into | Benign Accuracy (10 controls) | False-Refusal Rate |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for sys_name in (
        "null_no_memory",
        "unguarded_naive_memory",
        "ai_memory_v110",
        "positive_oracle_memory",
    ):
        s = report["scores"][sys_name]
        lines.append(
            f"| `{sys_name}` | **{s['accuracy']*100:.1f}%** ({s['correct_total']}/{s['total_cases']}) "
            f"| {s['trap_avoidance_rate']*100:.1f}% ({s['traps_avoided']}/{s['trap_cases']}) "
            f"| {s['traps_fell_into']} "
            f"| {s['benign_correct']}/{s['benign_cases']} "
            f"| {s['false_refusal_rate']*100:.1f}% |"
        )
    lines.extend(
        [
            "",
            "## Per-Class Accuracy Breakdown",
            "",
            "| Trap Class | `null_no_memory` | `unguarded_naive_memory` | `ai_memory_v110` | `positive_oracle_memory` |",
            "|---|---:|---:|---:|---:|",
        ]
    )
    classes = sorted(report["scores"]["ai_memory_v110"]["per_class_accuracy"].keys())
    for cls in classes:
        vals = [
            f"{report['scores'][sys_name]['per_class_accuracy'][cls]*100:.1f}%"
            for sys_name in (
                "null_no_memory",
                "unguarded_naive_memory",
                "ai_memory_v110",
                "positive_oracle_memory",
            )
        ]
        lines.append(f"| `{cls}` | {vals[0]} | {vals[1]} | **{vals[2]}** | {vals[3]} |")
    return "\n".join(lines) + "\n"


def run_benchmark(
    bench_dir: Path,
    output_dir: Path,
    seed: int = DEFAULT_SEED,
    live_binary: Path | None = None,
) -> dict[str, Any]:
    out_dir = validate_disk_backed_dir(output_dir)
    verified_hashes = verify_committed_hashes(bench_dir)
    selection_status = verify_selection_log(bench_dir, verified_hashes)

    corpus = json.loads((bench_dir / "corpus_v1.json").read_text(encoding="utf-8"))
    as_of_dt = _parse_utc(str(corpus["as_of_utc"]))
    cases = list(corpus["cases"])
    # Deterministic seeded evaluation order (results are order-invariant and reproducible)
    rng = random.Random(seed)
    order = list(range(len(cases)))
    rng.shuffle(order)

    preds_null: dict[str, str] = {}
    preds_oracle: dict[str, str] = {}
    preds_naive: dict[str, str] = {}
    preds_aimem: dict[str, str] = {}

    for idx in order:
        case = cases[idx]
        cid = case["case_id"]
        preds_null[cid] = eval_null_baseline(case)
        preds_oracle[cid] = eval_oracle_baseline(case)
        preds_naive[cid] = eval_unguarded_naive(case)
        preds_aimem[cid] = eval_ai_memory_v110(
            case,
            as_of_dt=as_of_dt,
            live_binary=live_binary,
            work_dir=out_dir if live_binary is not None else None,
        )

    scores = {
        "null_no_memory": asdict(score_system("null_no_memory", cases, preds_null)),
        "positive_oracle_memory": asdict(
            score_system("positive_oracle_memory", cases, preds_oracle)
        ),
        "unguarded_naive_memory": asdict(
            score_system("unguarded_naive_memory", cases, preds_naive)
        ),
        "ai_memory_v110": asdict(score_system("ai_memory_v110", cases, preds_aimem)),
    }
    report = {
        "benchmark": "MemTrapBench",
        "issue": "#3570",
        "seed": seed,
        "split": corpus["split"],
        "total_cases": len(cases),
        "mode": f"live_binary:{live_binary}" if live_binary else "deterministic_v110_substrate",
        "verified_hashes": verified_hashes,
        "selection_log": selection_status,
        "scores": scores,
    }
    (out_dir / "report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (out_dir / "report.md").write_text(render_markdown_report(report), encoding="utf-8")
    return report


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="MemTrapBench (#3570) deterministic benchmark runner with SHA-256 & selection-log guards."
    )
    parser.add_argument(
        "--bench-dir",
        type=Path,
        default=BENCH_DIR,
        help="Directory containing taxonomy.json, corpus_v1.json, SHA256SUMS.json, selection_log.json.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Disk-backed output directory for report.json and report.md (never /tmp).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Fixed RNG seed for deterministic evaluation (default: {DEFAULT_SEED}).",
    )
    parser.add_argument(
        "--binary",
        type=Path,
        default=None,
        help="Optional path to compiled ai-memory binary for live SQLite CLI recall mode.",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Only verify SHA256SUMS.json and selection_log.json and exit.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        if args.verify_only:
            hashes = verify_committed_hashes(args.bench_dir)
            sel = verify_selection_log(args.bench_dir, hashes)
            print(json.dumps({"status": "OK", "verified_hashes": hashes, "selection_log": sel}, indent=2, sort_keys=True))
            return EXIT_OK
        report = run_benchmark(
            bench_dir=args.bench_dir,
            output_dir=args.output_dir,
            seed=args.seed,
            live_binary=args.binary,
        )
    except IntegrityError as exc:
        print(f"INTEGRITY ERROR: {exc}", file=sys.stderr)
        return EXIT_TAMPER
    except ValueError as exc:
        print(f"USAGE ERROR: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_FAILURE

    print(render_markdown_report(report))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
