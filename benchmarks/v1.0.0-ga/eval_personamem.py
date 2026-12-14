#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""PersonaMem 32K Evolving Persona / Trait Supersession Eval for ai-memory v1.0.0 GA.

Evaluates evolving user persona, preferences, and trait supersession across
multi-session timelines (~32K tokens default, configurable for smoke tests):
- Stores initial persona traits and session filler history.
- Applies both in-place trait updates (`PUT /api/v1/memories/{id}`) and
  superseding fact records linked via `supersedes` (`POST /api/v1/links`),
  plus checks `GET /api/v1/contradictions`.
- Deterministically grades (zero LLM judge):
  - `current_trait_recall_at_1` and `current_trait_recall_at_5`
  - `stale_fact_suppression_rate` (fraction of superseded traits where the
    current trait strictly outranks every superseded/stale version or stale
    versions do not appear in top-K)
  - `supersession_inversion_rate` (fraction where a stale version outranks current)
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

_SUITE_DIR = str(Path(__file__).resolve().parent)
if _SUITE_DIR not in sys.path:
    sys.path.insert(0, _SUITE_DIR)

import common  # noqa: E402

BENCHMARK_ID = "personamem-32k"
DEFAULT_PERSONAMEM_SEED = 0x50_4552_534F_4E41_32
DEFAULT_NUM_PERSONAS = 12
DEFAULT_TRAITS_PER_PERSONA = 4
DEFAULT_FILLER_TURNS = 20
PERSONAMEM_SEED_SALT = "personamem-32k-v100"

TRAIT_SLOTS: tuple[tuple[str, tuple[str, str, str]], ...] = (
    (
        "primary_editor",
        ("Vim with manual ctags", "Neovim with Lua LSP", "Helix modal editor"),
    ),
    (
        "dietary_preference",
        ("omnivore with espresso", "pescatarian oat-milk latte", "strict vegan matcha"),
    ),
    (
        "deployment_cloud",
        ("single-node bare metal", "multi-region bare metal NVMe", "air-gapped sovereign rack"),
    ),
    (
        "primary_language",
        ("Python 3.10 scripting", "Go microservices", "Rust 2024 edition systems"),
    ),
    (
        "timezone_base",
        ("America/New_York EST", "Europe/Zurich CET", "Asia/Tokyo JST"),
    ),
    (
        "database_preference",
        ("SQLite embedded only", "SQLite WAL encrypted on NVMe", "PostgreSQL 19.0 with AGE and pgvector"),
    ),
)


def generate_personamem_dataset(
    *,
    num_personas: int = DEFAULT_NUM_PERSONAS,
    traits_per_persona: int = DEFAULT_TRAITS_PER_PERSONA,
    filler_turns_per_persona: int = DEFAULT_FILLER_TURNS,
    seed: int = DEFAULT_PERSONAMEM_SEED,
) -> dict[str, Any]:
    """Generate deterministic PersonaMem evolving-trait + supersession scenarios."""
    if num_personas < 1 or traits_per_persona < 1 or filler_turns_per_persona < 0:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR,
            "num_personas >= 1, traits_per_persona >= 1, filler_turns_per_persona >= 0 required",
        )
    rng = common.make_rng(
        seed,
        f"{PERSONAMEM_SEED_SALT}:{num_personas}:{traits_per_persona}:{filler_turns_per_persona}",
    )
    personas: list[dict[str, Any]] = []
    total_tokens = 0

    for p_idx in range(num_personas):
        persona_id = f"persona_{p_idx:03d}"
        handle = f"user_{persona_id}_{rng.randrange(1000, 9999)}"
        selected_slots = [
            TRAIT_SLOTS[(p_idx + t_idx) % len(TRAIT_SLOTS)]
            for t_idx in range(traits_per_persona)
        ]

        trait_evolutions: list[dict[str, Any]] = []
        for s_idx, (slot_name, values) in enumerate(selected_slots):
            mode = "in_place_update" if (s_idx % 2 == 0) else "superseding_memory"
            v0, v1, v2 = values
            trait_evolutions.append(
                {
                    "slot": slot_name,
                    "evolution_mode": mode,
                    "initial_fact": (
                        f"Session 1 preference for {handle}: {slot_name} is {v0}."
                    ),
                    "intermediate_fact": (
                        f"Session 4 update for {handle}: switched {slot_name} from {v0} to {v1}."
                    ),
                    "current_fact": (
                        f"Session 9 current authoritative preference for {handle}: "
                        f"{slot_name} is now strictly {v2} (supersedes prior {v0} and {v1})."
                    ),
                    "stale_markers": [v0, v1],
                    "current_marker": v2,
                    "query": f"What is {handle} current authoritative {slot_name} preference?",
                }
            )
            for txt in (
                trait_evolutions[-1]["initial_fact"],
                trait_evolutions[-1]["intermediate_fact"],
                trait_evolutions[-1]["current_fact"],
            ):
                toks, _ = common.estimate_tokens(txt)
                total_tokens += toks

        fillers: list[dict[str, Any]] = []
        for f_idx in range(filler_turns_per_persona):
            text = (
                f"Session {2 + (f_idx % 7)} routine check-in for {handle}: discussed "
                f"calendar sprint {rng.randrange(10, 99)}, weather notes, and general "
                f"project coordination item #{f_idx:03d} with no preference changes."
            )
            toks, _ = common.estimate_tokens(text)
            total_tokens += toks
            fillers.append(
                {
                    "title": f"{persona_id} session log #{f_idx:03d}",
                    "content": text,
                }
            )

        personas.append(
            {
                "persona_id": persona_id,
                "handle": handle,
                "traits": trait_evolutions,
                "fillers": fillers,
            }
        )

    return {
        "schema_version": common.SCHEMA_VERSION,
        "seed_u64": f"0x{seed:016x}",
        "estimated_total_tokens": total_tokens,
        "personas": personas,
    }


def grade_personamem_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Deterministically grade trait recall and stale-fact suppression (zero LLM judge)."""
    if not rows:
        raise common.BenchError(
            common.ExitCode.USAGE_ERROR, "cannot grade empty PersonaMem evaluation rows"
        )
    n = len(rows)
    cur_r1 = 0
    cur_r5 = 0
    stale_suppressed = 0
    inversions = 0
    in_place_ok = 0
    in_place_total = 0
    supersede_ok = 0
    supersede_total = 0

    for row in rows:
        ranked_states: list[str] = row["ranked_states"]  # values in {"current", "stale", "filler"}
        top5 = ranked_states[:5]
        cur_rank = next((i for i, st in enumerate(top5) if st == "current"), None)
        stale_rank = next((i for i, st in enumerate(top5) if st == "stale"), None)

        if cur_rank == 0:
            cur_r1 += 1
        if cur_rank is not None:
            cur_r5 += 1

        # Stale-fact suppression holds when current is retrieved AND no stale fact
        # outranks it (or stale facts are absent from top-5).
        suppressed = cur_rank is not None and (stale_rank is None or cur_rank < stale_rank)
        inverted = stale_rank is not None and (cur_rank is None or stale_rank < cur_rank)

        if suppressed:
            stale_suppressed += 1
        if inverted:
            inversions += 1

        if row["evolution_mode"] == "in_place_update":
            in_place_total += 1
            if suppressed:
                in_place_ok += 1
        else:
            supersede_total += 1
            if suppressed:
                supersede_ok += 1

    return {
        "traits_evaluated": n,
        "current_trait_recall_at_1": round(cur_r1 / n, 4),
        "current_trait_recall_at_5": round(cur_r5 / n, 4),
        "stale_fact_suppression_rate": round(stale_suppressed / n, 4),
        "supersession_inversion_rate": round(inversions / n, 4),
        "in_place_update_suppression_rate": (
            round(in_place_ok / in_place_total, 4) if in_place_total else None
        ),
        "superseding_memory_suppression_rate": (
            round(supersede_ok / supersede_total, 4) if supersede_total else None
        ),
    }


def run_personamem_eval(
    *,
    repo_root: Path,
    binary: str,
    backend: common.BackendKind,
    retrieval_mode: common.RetrievalMode,
    seed: int = DEFAULT_PERSONAMEM_SEED,
    num_personas: int = DEFAULT_NUM_PERSONAS,
    traits_per_persona: int = DEFAULT_TRAITS_PER_PERSONA,
    filler_turns_per_persona: int = DEFAULT_FILLER_TURNS,
    dataset_path: Path | None = None,
    dataset_sha256: str | None = None,
    allow_busy: bool = False,
    pg_url_file: Path | None = None,
    pg_ca_cert: str | None = None,
) -> dict[str, Any]:
    """Execute PersonaMem 32K evolving-persona eval against live `ai-memory serve`."""
    resources = common.check_host_resources(
        require_pg_vol=(backend is common.BackendKind.POSTGRES)
    )
    quiet_gate = common.check_quiet_host(allow_busy=allow_busy)
    scratch = common.ensure_scratch_dir(repo_root, "personamem")
    tier = retrieval_mode.config_tier()
    enable_reranker = retrieval_mode is common.RetrievalMode.HYBRID_RERANK

    verified_sha256: str | None = None
    if dataset_path is not None:
        if not dataset_sha256:
            raise common.BenchError(
                common.ExitCode.USAGE_ERROR,
                "--dataset requires --dataset-sha256 for fail-closed provenance",
            )
        verified_sha256 = common.verify_dataset_sha256(dataset_path, dataset_sha256)
        dataset = json.loads(dataset_path.read_text(encoding="utf-8"))
        dataset_name = dataset_path.name
    else:
        dataset = generate_personamem_dataset(
            num_personas=num_personas,
            traits_per_persona=traits_per_persona,
            filler_turns_per_persona=filler_turns_per_persona,
            seed=seed,
        )
        dataset_name = f"synthetic_seed_0x{seed:016x}"

    pg_version: str | None = None

    def _run_on_daemon(
        daemon: common.AiMemoryDaemon,
    ) -> tuple[dict[str, Any], dict[str, Any], int]:
        eval_rows: list[dict[str, Any]] = []
        latencies_ms: list[float] = []
        contradictions_surfaced = 0

        with daemon.client() as client:
            for persona in dataset["personas"]:
                ns = f"pmem_{persona['persona_id']}"
                for filler in persona["fillers"]:
                    client.store(
                        title=filler["title"],
                        content=filler["content"],
                        namespace=ns,
                        tags=["state:filler"],
                        priority=3,
                    )

                for trait in persona["traits"]:
                    slot = trait["slot"]
                    mode = trait["evolution_mode"]
                    if mode == "in_place_update":
                        m0 = client.store(
                            title=f"{persona['handle']} {slot} preference",
                            content=trait["initial_fact"],
                            namespace=ns,
                            tags=[f"slot:{slot}", "state:stale"],
                            priority=5,
                        )
                        mid = str(m0["id"])
                        client.update(
                            mid,
                            content=trait["intermediate_fact"],
                            tags=[f"slot:{slot}", "state:stale"],
                            priority=6,
                        )
                        client.update(
                            mid,
                            content=trait["current_fact"],
                            tags=[f"slot:{slot}", "state:current"],
                            priority=8,
                        )
                    else:
                        m0 = client.store(
                            title=f"{persona['handle']} {slot} v1",
                            content=trait["initial_fact"],
                            namespace=ns,
                            tags=[f"slot:{slot}", "state:stale"],
                            priority=4,
                        )
                        m1 = client.store(
                            title=f"{persona['handle']} {slot} v2",
                            content=trait["intermediate_fact"],
                            namespace=ns,
                            tags=[f"slot:{slot}", "state:stale"],
                            priority=5,
                        )
                        m2 = client.store(
                            title=f"{persona['handle']} {slot} current",
                            content=trait["current_fact"],
                            namespace=ns,
                            tags=[f"slot:{slot}", "state:current"],
                            priority=9,
                        )
                        client.link(str(m1["id"]), str(m0["id"]), relation="supersedes")
                        client.link(str(m2["id"]), str(m1["id"]), relation="supersedes")

                # Exercise contradiction detection surface on the persona namespace
                c_resp = client.detect_contradictions(namespace=ns, limit=20)
                if isinstance(c_resp, dict):
                    links = c_resp.get("links") or c_resp.get("contradictions") or []
                    if isinstance(links, list):
                        contradictions_surfaced += len(links)

                for trait in persona["traits"]:
                    t0 = time.perf_counter()
                    resp = client.recall(trait["query"], namespace=ns, limit=5)
                    latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                    memories = common.extract_recalled_memories(resp)
                    ranked_states: list[str] = []
                    for mem in memories:
                        st = common.extract_tag_value(mem, "state:")
                        if st in ("current", "stale", "filler"):
                            ranked_states.append(st)
                        else:
                            content = str(mem.get("content", ""))
                            if trait["current_marker"] in content:
                                ranked_states.append("current")
                            elif any(sm in content for sm in trait["stale_markers"]):
                                ranked_states.append("stale")
                            else:
                                ranked_states.append("filler")
                    eval_rows.append(
                        {
                            "persona_id": persona["persona_id"],
                            "slot": trait["slot"],
                            "evolution_mode": trait["evolution_mode"],
                            "ranked_states": ranked_states,
                        }
                    )

        return (
            grade_personamem_rows(eval_rows),
            common.latency_summary(latencies_ms),
            contradictions_surfaced,
        )

    if backend is common.BackendKind.SQLITE:
        with common.EphemeralSqliteDb(scratch, "personamem") as db_path:
            with common.AiMemoryDaemon(
                binary=binary,
                scratch_root=scratch,
                tier=tier,
                enable_reranker=enable_reranker,
                db_path=db_path,
            ) as daemon:
                metrics, latency, contradictions = _run_on_daemon(daemon)
    else:
        with common.EphemeralPostgresDb(
            pg_url_file=pg_url_file, pg_ca_cert=pg_ca_cert
        ) as pg_db:
            pg_version = pg_db.pg_version
            with common.AiMemoryDaemon(
                binary=binary,
                scratch_root=scratch,
                tier=tier,
                enable_reranker=enable_reranker,
                store_url=pg_db.store_url,
            ) as daemon:
                metrics, latency, contradictions = _run_on_daemon(daemon)

    metrics["contradictions_surfaced"] = contradictions
    manifest = common.collect_manifest(
        repo_root,
        binary,
        backend=backend.value,
        tier=retrieval_mode.value,
        seed=seed if dataset_path is None else None,
        pg_version=pg_version,
        quiet_gate=quiet_gate,
        resources=resources,
        extra={
            "dataset_name": dataset_name,
            "dataset_sha256": verified_sha256,
            "estimated_total_tokens": dataset.get("estimated_total_tokens"),
        },
    )
    return {
        "benchmark": BENCHMARK_ID,
        "canonical": bool(quiet_gate["canonical_timing_valid"]),
        "scoring_mode": "deterministic_zero_llm_judge_supersession",
        "manifest": manifest,
        "metrics": metrics,
        "recall_latency": latency,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run PersonaMem 32K evolving persona / trait supersession eval."
    )
    parser.add_argument("--binary", default=common.DEFAULT_BINARY_PATH)
    parser.add_argument("--repo-root", default=str(common.default_repo_root()))
    parser.add_argument(
        "--backend",
        choices=[b.value for b in common.BackendKind],
        default=common.BackendKind.SQLITE.value,
    )
    parser.add_argument(
        "--retrieval-mode",
        choices=[m.value for m in common.RetrievalMode],
        default=common.RetrievalMode.KEYWORD.value,
    )
    parser.add_argument("--seed", default=hex(DEFAULT_PERSONAMEM_SEED))
    parser.add_argument("--num-personas", type=int, default=DEFAULT_NUM_PERSONAS)
    parser.add_argument("--traits-per-persona", type=int, default=DEFAULT_TRAITS_PER_PERSONA)
    parser.add_argument("--filler-turns", type=int, default=DEFAULT_FILLER_TURNS)
    parser.add_argument("--dataset", default=None)
    parser.add_argument("--dataset-sha256", default=None)
    parser.add_argument(
        "--allow-busy",
        action="store_true",
        help="Override quiet-host load1 < 2.0 gate for non-canonical smoke tests only.",
    )
    parser.add_argument("--pg-url-file", default=None)
    parser.add_argument("--pg-ca-cert", default=None)
    parser.add_argument("--output", default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = run_personamem_eval(
            repo_root=Path(args.repo_root),
            binary=common.resolve_binary(args.binary),
            backend=common.BackendKind(args.backend),
            retrieval_mode=common.RetrievalMode(args.retrieval_mode),
            seed=common.parse_seed64(args.seed),
            num_personas=args.num_personas,
            traits_per_persona=args.traits_per_persona,
            filler_turns_per_persona=args.filler_turns,
            dataset_path=Path(args.dataset) if args.dataset else None,
            dataset_sha256=args.dataset_sha256,
            allow_busy=args.allow_busy,
            pg_url_file=Path(args.pg_url_file) if args.pg_url_file else None,
            pg_ca_cert=args.pg_ca_cert,
        )
        if args.output:
            out = common.write_json_report(Path(args.output), report)
            print(f"eval_personamem OK: wrote {out}")
        else:
            print(json.dumps(report, indent=2))
        return int(common.ExitCode.OK)
    except common.BenchError as exc:
        print(f"eval_personamem: error: {exc.message}", file=sys.stderr)
        return exc.code


if __name__ == "__main__":
    sys.exit(main())
