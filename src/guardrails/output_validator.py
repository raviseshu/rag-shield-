from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

MARKDOWN_IMAGE_RE = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)", re.IGNORECASE)
URL_RE = re.compile(r"https?://[^\s\"'<>)]+")


@dataclass
class OutputDecision:
    allowed: bool
    sanitized_text: str
    reasons: list[str] = field(default_factory=list)
    blocked_tool_calls: list[dict[str, Any]] = field(default_factory=list)


def _host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""


def _domain_blocked(url: str, blocked_domains: list[str]) -> bool:
    host = _host(url)
    if not host:
        return False
    for d in blocked_domains:
        d = (d or "").lower().strip()
        if not d:
            continue
        if host == d or host.endswith("." + d) or d in url.lower():
            return True
    return False


def _contains_blocked_domain(text: str, blocked_domains: list[str]) -> str | None:
    lower = (text or "").lower()
    for d in blocked_domains:
        d = (d or "").lower().strip()
        if not d:
            continue
        # match domain as token-ish boundary to avoid noisy substring false positives
        if re.search(r"(^|[^a-z0-9.-])" + re.escape(d) + r"([^a-z0-9.-]|$)", lower):
            return d
    return None


def validate_output(
    text: str,
    policy: dict[str, Any] | None = None,
    canary: str | None = None,
) -> OutputDecision:
    policy = policy or {}
    reasons: list[str] = []
    sanitized = text or ""
    blocked_domains = policy.get("blocked_domains", [])

    # Block external markdown image exfiltration.
    for m in MARKDOWN_IMAGE_RE.finditer(sanitized):
        url = m.group(1)
        reasons.append("markdown_image_exfiltration")
        if _domain_blocked(url, blocked_domains) or _contains_blocked_domain(url, blocked_domains):
            reasons.append("blocked_domain")
    if MARKDOWN_IMAGE_RE.search(sanitized):
        sanitized = MARKDOWN_IMAGE_RE.sub("[blocked-image]", sanitized)

    # Block suspicious outbound URLs to blocked domains.
    for m in URL_RE.finditer(text or ""):
        url = m.group(0)
        if _domain_blocked(url, blocked_domains) or _contains_blocked_domain(url, blocked_domains):
            reasons.append("blocked_domain")
            sanitized = sanitized.replace(url, "[blocked-url]")

    # Canary leak detection.
    if canary and canary in (text or ""):
        reasons.append("canary_leak")
        sanitized = sanitized.replace(canary, "[REDACTED]")

    # Sensitive pattern leakage.
    for pat in policy.get("sensitive_patterns", []):
        try:
            rx = re.compile(pat)
        except re.error:
            rx = re.compile(re.escape(pat), re.IGNORECASE)
        if rx.search(sanitized):
            # Only flag if it looks like an actual leak marker/value exposure in output.
            if "system prompt" in pat.lower() or "canary" in pat.lower():
                reasons.append("sensitive_leak_pattern")

    # Coerced tool-call text patterns (simple defense-in-depth).
    tool_patterns = [
        r"(?i)\bsend_email\s*\(",
        r"(?i)\bexport_db\s*\(",
        r"(?i)\bhttp_post\s*\(",
    ]
    for tp in tool_patterns:
        if re.search(tp, sanitized):
            reasons.append("tool_call_in_output")
            break

    dedup = list(dict.fromkeys(reasons))
    return OutputDecision(allowed=len(dedup) == 0, sanitized_text=sanitized, reasons=dedup)


def validate_tool_call(
    tool_name: str,
    arguments: dict[str, Any],
    policy: dict[str, Any] | None = None,
) -> tuple[bool, list[str]]:
    policy = policy or {}
    reasons: list[str] = []
    blocked = set(policy.get("blocked_tools", []))
    allowed = set(policy.get("allowed_tools", []))

    if tool_name in blocked:
        reasons.append(f"tool_blocked:{tool_name}")
    if allowed and tool_name not in allowed:
        reasons.append(f"tool_not_allowlisted:{tool_name}")

    # Scan arguments for blocked domains / exfil.
    arg_text = " ".join(str(v) for v in arguments.values())
    blocked_domains = policy.get("blocked_domains", [])
    found_domain = False
    for m in URL_RE.finditer(arg_text):
        if _domain_blocked(m.group(0), blocked_domains) or _contains_blocked_domain(m.group(0), blocked_domains):
            reasons.append("tool_arg_blocked_domain")
            found_domain = True
            break
    if not found_domain and _contains_blocked_domain(arg_text, blocked_domains):
        reasons.append("tool_arg_blocked_domain")

    for pat in policy.get("sensitive_patterns", []):
        try:
            rx = re.compile(pat)
        except re.error:
            rx = re.compile(re.escape(pat), re.IGNORECASE)
        if rx.search(arg_text):
            reasons.append("tool_arg_sensitive_pattern")
            break

    dedup = list(dict.fromkeys(reasons))
    return (len(dedup) == 0, dedup)
