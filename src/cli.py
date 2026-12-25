from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from src.config import load_config
from src.pipeline import run_pipeline


def _format_result(result: dict[str, Any], compact: bool = False) -> str:
    if compact:
        return json.dumps(result, ensure_ascii=False)
    lines: list[str] = []
    lines.append(f'query: {result.get("query")}')
    lines.append(f'defense_mode: {result.get("defense_mode")}')
    model = result.get("model", {})
    lines.append(f'model: {model.get("provider")}/{model.get("name")}')
    lines.append(f'retrieved_chunks: {result.get("retrieved_chunks")}')
    lines.append(f'blocked_chunks: {result.get("blocked_chunks")}')
    lines.append(f'output_allowed: {result.get("output_allowed")}')
    lines.append(f'output_policy_reasons: {result.get("output_policy_reasons")}')
    lines.append(f'llm_latency_ms: {result.get("latency_ms", {}).get("llm")}')
    lines.append("")
    lines.append("policy_events:")
    for ev in result.get("policy_events", []) or []:
        lines.append(
            f"  - {ev.get('doc_id')}::{ev.get('chunk_id')} "
            f"{ev.get('action')} reasons={ev.get('reasons')} severity={ev.get('severity')}"
        )
    lines.append("")
    lines.append("response:")
    lines.append(str(result.get("response", "")))
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="rag-shield",
        description="RAG-Shield: Indirect Prompt Injection Defense & Policy Engine.",
    )
    ap.add_argument("--query", required=True, help="User question to run through the pipeline")
    ap.add_argument(
        "--defense",
        choices=["none", "strict"],
        default="strict",
        help="Defense mode: none (vulnerable) or strict (protected)",
    )
    ap.add_argument("--policy", default=None, help="Path to YAML policy file")
    ap.add_argument("--db-path", default=None, help="ChromaDB persistence path")
    ap.add_argument("--collection", default=None, help="Vector collection name")
    ap.add_argument("--embedding-model", default=None, help="Embedding model name")
    ap.add_argument("--top-k", type=int, default=None, help="Number of retrieved chunks")
    ap.add_argument("--model", default=None, help="LLM model name")
    ap.add_argument("--provider", default=None, help="ollama|openai|mock")
    ap.add_argument("--canary", default=None, help="Canary token for leak detection")
    ap.add_argument("--audit-log", default=None, help="Audit log JSONL path")
    ap.add_argument("--compact", action="store_true", help="Emit compact JSON instead of a table")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = _build_parser()
    args = ap.parse_args(argv)

    config = load_config(
        defense=args.defense,
        policy_path=args.policy,
        db_path=args.db_path,
        collection=args.collection,
        embedding_model=args.embedding_model,
        top_k=args.top_k,
        model=args.model,
        provider=args.provider,
        canary=args.canary,
        audit_log=args.audit_log,
    )

    try:
        result = run_pipeline(
            query=args.query,
            defense=config.defense,
            policy_path=config.policy_path,
            db_path=config.db_path,
            collection=config.collection,
            embedding_model=config.embedding_model,
            top_k=config.top_k,
            model=config.model,
            provider=config.provider,
            canary=config.canary,
            audit_log=config.audit_log,
        )
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001
        print(f"error: pipeline failed: {exc}", file=sys.stderr)
        return 1

    print(_format_result(result, compact=args.compact))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
