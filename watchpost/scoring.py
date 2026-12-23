"""Deterministic hot-score rules. No model, no network."""

from __future__ import annotations

import re

BASE_BY_CATEGORY = {
    "vuln": 35,
    "scene": 20,
    "news": 15,
    "raw": 5,
}
DEFAULT_BASE = 10

# Fixed keyword list. Each keyword counts at most once.
KEYWORDS = (
    ("zero-day", 20),
    ("0-day", 20),
    ("actively exploited", 20),
    ("exploited in the wild", 20),
    ("remote code execution", 15),
    ("rce", 15),
    ("ransomware", 15),
    ("critical", 12),
    ("exploitation", 12),
    ("breach", 10),
    ("emergency", 10),
    ("exploit", 8),
    ("malware", 8),
    ("kev", 8),
    ("outage", 8),
    ("vulnerability", 6),
    ("attack", 6),
    ("phishing", 5),
    ("cve", 5),
)

_PATTERNS = tuple(
    (re.compile(r"(?<![a-z0-9])" + re.escape(word) + r"(?![a-z0-9])"), points)
    for word, points in KEYWORDS
)


def hot_score(category, title="", body="", tags=()) -> int:
    """Return a deterministic 0..100 heat score for an event."""
    category_key = str(category or "").strip().lower()
    score = BASE_BY_CATEGORY.get(category_key, DEFAULT_BASE)

    if isinstance(tags, str):
        tag_text = tags
    elif tags:
        tag_text = " ".join(str(tag) for tag in tags)
    else:
        tag_text = ""
    haystack = " ".join(
        part for part in (str(title or ""), str(body or ""), tag_text) if part
    ).lower()

    for pattern, points in _PATTERNS:
        if pattern.search(haystack):
            score += points

    if score < 0:
        return 0
    if score > 100:
        return 100
    return int(score)


__all__ = ["hot_score"]
