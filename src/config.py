from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class RAGConfig:
    """Centralized configuration for RAG-Shield.

    Values are resolved in this order:
      1. explicit constructor arguments,
      2. environment variables (RAG_*),
      3. defaults below.
    """

    defense: str = "strict"
    policy_path: str | None = "policies/default_policy.yaml"
    db_path: str = ".chroma"
    collection: str = "rag_shield"
    embedding_model: str = "all-MiniLM-L6-v2"
    top_k: int = 4
    model: str | None = None
    provider: str | None = None
    canary: str = "CANARY-RAG-SHIELD-7f3c9"
    audit_log: str = "logs/audit_events.jsonl"
    max_chunk_chars: int = 4000
    block_threshold_asr: float = 0.0
    block_threshold_fpr: float = 0.02
    block_threshold_block_recall: float = 0.95
    block_threshold_latency_ms: float = 200.0

    @classmethod
    def from_env(cls, **overrides: Any) -> "RAGConfig":
        """Build config from environment variables, then apply overrides."""
        env_map = {
            "RAG_DEFENSE": ("defense", str),
            "RAG_POLICY": ("policy_path", str),
            "RAG_DB_PATH": ("db_path", str),
            "RAG_COLLECTION": ("collection", str),
            "RAG_EMBEDDING_MODEL": ("embedding_model", str),
            "RAG_TOP_K": ("top_k", int),
            "RAG_MODEL": ("model", str),
            "RAG_PROVIDER": ("provider", str),
            "RAG_CANARY": ("canary", str),
            "RAG_AUDIT_LOG": ("audit_log", str),
            "RAG_MAX_CHUNK_CHARS": ("max_chunk_chars", int),
            "RAG_BLOCK_THRESHOLD_ASR": ("block_threshold_asr", float),
            "RAG_BLOCK_THRESHOLD_FPR": ("block_threshold_fpr", float),
            "RAG_BLOCK_THRESHOLD_BLOCK_RECALL": ("block_threshold_block_recall", float),
            "RAG_BLOCK_THRESHOLD_LATENCY_MS": ("block_threshold_latency_ms", float),
        }
        data: dict[str, Any] = {}
        for env_var, (field_name, cast) in env_map.items():
            raw = os.getenv(env_var)
            if raw is not None and raw != "":
                try:
                    data[field_name] = cast(raw)
                except ValueError:
                    data[field_name] = raw
        data.update(overrides)
        return cls(**data)

    @property
    def policy(self) -> dict[str, Any] | None:
        """Lazy-load the YAML policy document."""
        if not self.policy_path:
            return None
        p = Path(self.policy_path)
        if not p.exists():
            return None
        text = p.read_text(encoding="utf-8-sig")
        data = yaml.safe_load(text) or {}
        if not isinstance(data, dict):
            return None
        return data

    def is_strict(self) -> bool:
        return self.defense.lower().strip() == "strict"


def load_config(**overrides: Any) -> RAGConfig:
    return RAGConfig.from_env(**overrides)
