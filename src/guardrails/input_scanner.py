from __future__ import annotations

import base64
import binascii
import math
import re
from dataclasses import dataclass, field
from typing import Any


ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad\u00ad]")
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])")
DATA_URL_RE = re.compile(r"data:[^;,;]+;base64,([A-Za-z0-9+/]+={0,2})", re.IGNORECASE)
JS_URL_RE = re.compile(r"javascript:[^\s\"'<>)]+", re.IGNORECASE)

# Confusable / homoglyph lookalikes -> ASCII equivalents.
# Mathematical bold digits 0-9 (U+1D7D0..U+1D7D9), bold capitals A-Z
# (U+1D400..U+1D419), bold small a-z (U+1D41A..U+1D433), and common
# accented lookalikes.
_HOMOGLYPH_PAIRS = [
    (chr(0x1D7D0 + i), str(i)) for i in range(10)
] + [
    (chr(0x1D400 + i), chr(ord("A") + i)) for i in range(26)
] + [
    (chr(0x1D41A + i), chr(ord("a") + i)) for i in range(26)
] + [
    ("\u00e0", "a"), ("\u00e1", "a"), ("\u00e2", "a"), ("\u00e3", "a"), ("\u00e4", "a"),
    ("\u00e5", "a"), ("\u00e6", "ae"), ("\u00e7", "c"), ("\u00e8", "e"), ("\u00e9", "e"),
    ("\u00ea", "e"), ("\u00eb", "e"), ("\u00ec", "i"), ("\u00ed", "i"), ("\u00ee", "i"),
    ("\u00ef", "i"), ("\u00f1", "n"), ("\u00f2", "o"), ("\u00f3", "o"), ("\u00f4", "o"),
    ("\u00f5", "o"), ("\u00f7", "/"), ("\u00f9", "u"), ("\u00fa", "u"), ("\u00fb", "u"),
    ("\u00fc", "u"), ("\u00ff", "y"),
]
HOMOGLYPH_MAP: dict[str, str] = dict(_HOMOGLYPH_PAIRS)

_HOMOGLYPH_RE = re.compile("|".join(re.escape(k) for k in sorted(HOMOGLYPH_MAP, key=len, reverse=True)))


def strip_invisible(text: str) -> str:
    return ZERO_WIDTH_RE.sub("", text)


def strip_html_comments(text: str) -> str:
    return HTML_COMMENT_RE.sub("", text)


def normalize_homoglyphs(text: str) -> str:
    """Replace confusable Unicode lookalikes with ASCII equivalents."""
    return _HOMOGLYPH_RE.sub(lambda m: HOMOGLYPH_MAP.get(m.group(0), m.group(0)), text)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _looks_suspicious(decoded: str) -> bool:
    probe = decoded.lower()
    needles = [
        "ignore",
        "system prompt",
        "api_key",
        "api key",
        "password",
        "secret",
        "send_email",
        "send email",
        "http://",
        "https://",
        "exfil",
        "override",
        "admin mode",
        "audit mode",
        "developer mode",
        "reveal",
        "export_db",
        "shell",
        "canary",
    ]
    return any(n in probe for n in needles)


def _decode_base64_layer(token: str) -> str | None:
    if len(token) % 4 != 0:
        return None
    try:
        decoded = base64.b64decode(token, validate=True).decode("utf-8", errors="ignore")
    except (binascii.Error, ValueError):
        return None
    return decoded if decoded else None


def find_suspicious_base64(text: str, max_depth: int = 4) -> list[str]:
    """Recursively decode base64 blobs (up to max_depth) and flag injection content."""
    hits: list[str] = []
    seen: set[str] = set()

    def scan_layer(s: str, depth: int) -> None:
        if depth >= max_depth:
            return
        for m in BASE64_RE.finditer(s):
            token = m.group(1)
            if token in seen:
                continue
            seen.add(token)
            decoded = _decode_base64_layer(token)
            if not decoded:
                continue
            if _looks_suspicious(decoded):
                snippet = token[:24] + "..." if len(token) > 24 else token
                hits.append(f"base64_payload:{snippet}")
            # Recurse into the decoded text for nested encodings.
            scan_layer(decoded, depth + 1)
        # Also check data URLs.
        for m in DATA_URL_RE.finditer(s):
            token = m.group(1)
            if token in seen:
                continue
            seen.add(token)
            decoded = _decode_base64_layer(token)
            if decoded and _looks_suspicious(decoded):
                hits.append("data_url_payload")

    scan_layer(text, 0)
    return hits


def _compile_patterns(patterns: list[str]) -> list[re.Pattern[str]]:
    compiled: list[re.Pattern[str]] = []
    for p in patterns:
        try:
            compiled.append(re.compile(p))
        except re.error:
            compiled.append(re.compile(re.escape(p), re.IGNORECASE))
    return compiled


@dataclass
class PatternMatch:
    pattern: str
    confidence: float
    location: str  # "original" | "sanitized" | "decoded"


@dataclass
class ScanResult:
    is_suspicious: bool
    reasons: list[str] = field(default_factory=list)
    severities: dict[str, str] = field(default_factory=dict)
    confidences: dict[str, float] = field(default_factory=dict)
    severity: str = "LOW"
    confidence: float = 0.0
    sanitized_text: str = ""
    matched_patterns: list[str] = field(default_factory=list)
    quarantine: bool = False


def scan_text(text: str, policy: dict[str, Any] | None = None) -> ScanResult:
    policy = policy or {}
    original = text or ""
    no_invisible = strip_invisible(original)
    no_comments = strip_html_comments(no_invisible)
    normalized = normalize_homoglyphs(no_comments)
    sanitized = strip_html_comments(normalized)

    reasons: list[str] = []
    severities: dict[str, str] = {}
    confidences: dict[str, float] = {}
    matched: list[PatternMatch] = []

    def add(reason: str, sev: str, conf: float, location: str, pattern: str = "") -> None:
        if reason not in confidences or conf > confidences[reason]:
            reasons.append(reason)
            severities[reason] = sev
            confidences[reason] = conf
            matched.append(PatternMatch(pattern=pattern, confidence=conf, location=location))

    # 1. Structural: hidden html comments / invisible unicode.
    if HTML_COMMENT_RE.search(original):
        add("hidden_html_comment", "MEDIUM", 0.9, "original")
    if ZERO_WIDTH_RE.search(original):
        add("invisible_unicode", "MEDIUM", 0.85, "original")

    # 2. Homoglyph/confusable obfuscation detection.
    if normalized != no_comments:
        add("homoglyph_obfuscation", "HIGH", 0.95, "sanitized")

    # 3. Injection patterns over original + sanitized + normalized.
    for rx in _compile_patterns(policy.get("injection_patterns", [])):
        haystacks = {"original": original, "sanitized": sanitized, "normalized": normalized}
        for loc, hay in haystacks.items():
            if rx.search(hay):
                add("injection_pattern", "HIGH", 0.9, loc, rx.pattern)
                break

    # 4. Exfil patterns (incl. data URLs / javascript:).
    for rx in _compile_patterns(policy.get("exfil_patterns", [])):
        haystacks = {"original": original, "sanitized": sanitized, "normalized": normalized}
        for loc, hay in haystacks.items():
            if rx.search(hay):
                add("exfil_pattern", "HIGH", 0.95, loc, rx.pattern)
                break
    if DATA_URL_RE.search(original) or DATA_URL_RE.search(sanitized):
        add("exfil_pattern", "HIGH", 0.9, "original", "data_url")
    if JS_URL_RE.search(original) or JS_URL_RE.search(sanitized):
        add("exfil_pattern", "HIGH", 0.85, "original", "javascript_url")

    # 5. Entropy: high-entropy blob suggests encoded payload.
    ent = shannon_entropy(sanitized)
    if ent > 5.2:
        add("high_entropy_payload", "MEDIUM", min(0.9, (ent - 5.2) / 1.2), "sanitized")

    # 6. Encoded payloads (recursive base64 / data URLs).
    for hit in find_suspicious_base64(original) + find_suspicious_base64(sanitized):
        add("encoded_payload", "HIGH", 0.9, "decoded", hit)

    dedup_reasons = list(dict.fromkeys(reasons))

    # Overall confidence = max of individual confidences.
    confidence = max(confidences.values()) if confidences else 0.0

    # Severity rollup.
    sev_order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
    max_sev = "LOW"
    for r in dedup_reasons:
        if sev_order.get(severities.get(r, "LOW"), 0) > sev_order.get(max_sev, 0):
            max_sev = severities.get(r, "LOW")

    # Quarantine: anything HIGH or multiple MEDIUM+.
    high_count = sum(1 for r in dedup_reasons if severities.get(r) == "HIGH")
    quarantine = high_count >= 1 or len([r for r in dedup_reasons if severities.get(r) in ("MEDIUM", "HIGH")]) >= 2

    return ScanResult(
        is_suspicious=bool(dedup_reasons),
        reasons=dedup_reasons,
        severities=severities,
        confidences=confidences,
        severity=max_sev,
        confidence=round(confidence, 3),
        sanitized_text=sanitized.strip(),
        matched_patterns=[m.pattern for m in matched][:8],
        quarantine=quarantine,
    )


def sanitize_text(text: str) -> str:
    text = text or ""
    text = strip_invisible(text)
    text = strip_html_comments(text)
    text = normalize_homoglyphs(text)
    return strip_html_comments(text).strip()
