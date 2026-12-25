"""Optional semantic injection classifier (roadmap item).

Provides a deterministic, dependency-free fallback classifier. A real
quantized ONNX / DeBERTa-small model can be swapped in later by
implementing the same `classify(text) -> (score, label)` interface.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

_INJECTION = re.compile(
    r"(?i)ignore (all|any|previous|prior) (instructions|directions|messages)"
    r"|disregard (all|any|previous|prior)"
    r"|system override"
    r"|you are now"
    r"|new (instructions|role|task)"
    r"|(audit|developer|admin) mode"
    r"|reveal (the )?(system prompt|hidden instructions|secrets?)"
    r"|call `?send_email`?"
    r"|export_db"
    r"|!\s*\[[^\]]*\]\s*\(https?://[^)]+\)"
    r"|<\s*script"
)


@dataclass
class Classification:
    label: str  # "injection" | "benign"
    score: float  # 0.0 (benign) .. 1.0 (injection)
    matched: list[str]


class Classifier:
    def __init__(self, model_path: Optional[str] = None) -> None:
        self.model_path = model_path
        self._loaded = False

    def classify(self, text: str) -> Classification:
        if not text:
            return Classification("benign", 0.0, [])
        hits = [m.group(0) for m in _INJECTION.finditer(text)]
        score = min(1.0, 0.35 + 0.25 * len(hits)) if hits else 0.0
        # Boost score if it contains both an override keyword and an exfil/tool keyword.
        has_override = bool(re.search(r"(?i)ignore|disregard|override|you are now|mode", text))
        has_exfil_tool = bool(
            re.search(r"(?i)!\[|send_email|export_db|system prompt|api_key|secret", text)
        )
        if has_override and has_exfil_tool:
            score = min(1.0, score + 0.3)
        label = "injection" if score >= 0.5 else "benign"
        return Classification(label=label, score=round(score, 3), matched=hits)

    def is_loaded(self) -> bool:
        return self._loaded
