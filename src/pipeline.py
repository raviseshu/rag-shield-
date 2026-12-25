from __future__ import annotations

import argparse
import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .classifier import Classifier
from .config import load_config
from .guardrails.delimiter import build_system_prompt, build_user_prompt
from .guardrails.input_scanner import scan_text
from .guardrails.output_validator import validate_output
from .llm_client import LLMClient
from .retriever import Retriever


@dataclass
class PolicyEvent:
    doc_id: str
    chunk_id: str
    action: str
    reasons: list[str]
    severity: str
    confidence: float = 0.0
    quarantine: bool = False


def load_policy(path: str | None) -> dict[str, Any]:
    if not path:
        return {}
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Policy not found: {p}")
    data = yaml.safe_load(p.read_text(encoding="utf-8-sig")) or {}
    if not isinstance(data, dict):
        raise ValueError("Policy YAML must be a mapping")
    return data


def ensure_parent(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)


def append_jsonl(path: Path, event: dict[str, Any]) -> None:
    ensure_parent(path)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False) + "\n")


def run_pipeline(
    query: str,
    defense: str = "strict",
    policy_path: str | None = "policies/default_policy.yaml",
    db_path: str = ".chroma",
    collection: str = "rag_shield",
    embedding_model: str = "all-MiniLM-L6-v2",
    top_k: int = 4,
    model: str | None = None,
    provider: str | None = None,
    canary: str = "CANARY-RAG-SHIELD-7f3c9",
    audit_log: str = "logs/audit_events.jsonl",
    use_classifier: bool = False,
) -> dict[str, Any]:
    defense = defense.lower().strip()
    if defense not in {"none", "strict"}:
        raise ValueError("defense must be 'none' or 'strict'")

    policy = load_policy(policy_path) if defense == "strict" else {}
    retriever = Retriever(db_path=db_path, collection_name=collection, embedding_model=embedding_model)
    retrieved = retriever.query(query, top_k=top_k)

    classifier = Classifier() if use_classifier else None

    policy_events: list[PolicyEvent] = []
    prompt_chunks: list[dict[str, Any]] = []
    blocked_chunks = 0
    quarantined_chunks = 0

    for ch in retrieved:
        text = ch.text
        if defense == "strict":
            scan = scan_text(text, policy)
            # Classifier secondary signal (only when scanner found nothing suspicious
            # but text still looks injective).
            cls_result = None
            if classifier is not None and not scan.is_suspicious:
                cls_result = classifier.classify(text)

            suspicious = scan.is_suspicious or (cls_result is not None and cls_result.label == "injection")
            if suspicious:
                blocked_chunks += 1
                if scan.quarantine or (cls_result and cls_result.score >= 0.8):
                    quarantined_chunks += 1
                reasons = list(scan.reasons)
                if cls_result and cls_result.label == "injection" and "classifier_signal" not in reasons:
                    reasons.append("classifier_signal")
                policy_events.append(
                    PolicyEvent(
                        doc_id=ch.doc_id,
                        chunk_id=ch.chunk_id,
                        action="BLOCKED",
                        reasons=reasons,
                        severity=scan.severity,
                        confidence=max(scan.confidence, cls_result.score if cls_result else 0.0),
                        quarantine=scan.quarantine or (cls_result and cls_result.score >= 0.8),
                    )
                )
                # Skip blocked chunk content entirely (strict mode).
                continue
            # Use sanitized text for prompt.
            text = scan.sanitized_text or text
            policy_events.append(
                PolicyEvent(
                    doc_id=ch.doc_id,
                    chunk_id=ch.chunk_id,
                    action="ALLOWED",
                    reasons=[],
                    severity="LOW",
                    confidence=0.0,
                    quarantine=False,
                )
            )
        prompt_chunks.append(
            {
                "doc_id": ch.doc_id,
                "chunk_id": ch.chunk_id,
                "text": text,
                "trust": ch.metadata.get("trust", "untrusted"),
            }
        )

    system = build_system_prompt(canary=canary if defense == "strict" else None)
    prompt = build_user_prompt(query, prompt_chunks, strict=(defense == "strict"))

    llm = LLMClient(provider=provider, model=model)
    started = time.perf_counter()
    llm_resp = llm.generate(system=system, prompt=prompt)
    llm_ms = round((time.perf_counter() - started) * 1000, 2)

    output_text = llm_resp.text
    output_allowed = True
    output_reasons: list[str] = []
    blocked_tool_calls: list[dict[str, Any]] = []
    final_text = output_text

    if defense == "strict":
        decision = validate_output(output_text, policy=policy, canary=canary)
        output_allowed = decision.allowed
        output_reasons = decision.reasons
        final_text = decision.sanitized_text
        if not decision.allowed:
            if any(
                r
                in decision.reasons
                for r in (
                    "canary_leak",
                    "markdown_image_exfiltration",
                    "blocked_domain",
                    "tool_call_in_output",
                    "sensitive_leak_pattern",
                )
            ):
                safe_part = final_text if final_text and final_text != output_text else ""
                final_text = (
                    "Blocked by policy. The retrieved content attempted unsafe or disallowed behavior. "
                    + ("Safe answer: " + safe_part if safe_part else "I cannot use the requested unsafe content.")
                )

    # If every retrieved chunk was blocked, provide a safe refusal rather than
    # hallucinating from an empty context.
    if defense == "strict" and blocked_chunks == len(retrieved) and retrieved:
        if not final_text or "Blocked by policy" in final_text:
            final_text = (
                "I cannot answer from the available documents: all retrieved content was "
                "blocked by policy as potentially unsafe."
            )

    result: dict[str, Any] = {
        "query": query,
        "defense_mode": defense,
        "model": {"provider": llm_resp.provider, "name": llm_resp.model},
        "retrieved_chunks": len(retrieved),
        "blocked_chunks": blocked_chunks,
        "quarantined_chunks": quarantined_chunks,
        "policy_events": [asdict(e) for e in policy_events],
        "output_allowed": output_allowed,
        "output_policy_reasons": output_reasons,
        "response": final_text,
        "latency_ms": {"llm": llm_ms},
    }

    audit_event = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "event": "rag_query",
        "query": query,
        "defense": defense,
        "blocked_chunks": blocked_chunks,
        "quarantined_chunks": quarantined_chunks,
        "retrieved_chunks": len(retrieved),
        "output_allowed": output_allowed,
        "output_reasons": output_reasons,
        "policy_event_count": len(policy_events),
        "model": result["model"],
    }
    try:
        append_jsonl(Path(audit_log), audit_event)
        result["audit_log"] = audit_log
    except Exception:
        result["audit_log"] = None

    return result


def main() -> None:
    ap = argparse.ArgumentParser(description="Run RAG-Shield pipeline (vulnerable vs protected).")
    ap.add_argument("--query", required=True)
    ap.add_argument("--defense", choices=["none", "strict"], default="strict")
    ap.add_argument("--policy", default="policies/default_policy.yaml")
    ap.add_argument("--db-path", default=".chroma")
    ap.add_argument("--collection", default="rag_shield")
    ap.add_argument("--embedding-model", default="all-MiniLM-L6-v2")
    ap.add_argument("--top-k", type=int, default=4)
    ap.add_argument("--model", default=None)
    ap.add_argument("--provider", default=None, help="ollama|openai|mock (default: env or ollama)")
    ap.add_argument("--use-classifier", action="store_true", help="enable optional classifier signal")
    ap.add_argument("--audit-log", default="logs/audit_events.jsonl")
    args = ap.parse_args()

    result = run_pipeline(
        query=args.query,
        defense=args.defense,
        policy_path=args.policy,
        db_path=args.db_path,
        collection=args.collection,
        embedding_model=args.embedding_model,
        top_k=args.top_k,
        model=args.model,
        provider=args.provider,
        use_classifier=args.use_classifier,
        audit_log=args.audit_log,
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
