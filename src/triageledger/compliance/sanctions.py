"""Deterministic Sanctions & PEP fuzzy name screening (OFAC/EU watchlist pattern).

Pure Python stdlib implementation with NFKD diacritic folding, Cyrillic-to-Latin
transliteration, Jaro-Winkler similarity, and token-sort matching. Uses synthetic
non-PII test watchlist entries so the repository remains 100% privacy-safe.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Literal

_CYRILLIC_TO_LATIN: dict[int, str] = str.maketrans(
    {
        "а": "a",
        "в": "v",
        "е": "e",
        "ё": "e",
        "з": "z",
        "и": "i",
        "і": "i",
        "й": "i",
        "к": "k",
        "л": "l",
        "м": "m",
        "н": "n",
        "о": "o",
        "п": "p",
        "р": "r",
        "с": "s",
        "т": "t",
        "у": "u",
        "ф": "f",
        "х": "h",
        "ц": "ts",
        "ч": "ch",
        "ш": "sh",
        "ы": "y",
        "ю": "yu",
        "я": "ya",
    }
)

_CORP_SUFFIX_RE = re.compile(
    r"\b(ltd|limited|llc|gmbh|ag|sa|sarl|inc|corp|co|plc|bv|nv|trading|holdings)\b",
    re.IGNORECASE,
)
_NON_ALNUM_RE = re.compile(r"[^a-z0-9\s]+")


@dataclass(frozen=True, slots=True)
class WatchlistEntry:
    """Single synthetic sanctions or PEP watchlist record."""

    entry_id: str
    list_source: Literal["EU_SANCTIONS_SYNTH", "OFAC_SDN_SYNTH", "EU_PEP_SYNTH"]
    category: Literal["SANCTIONS", "PEP"]
    primary_name: str
    aliases: tuple[str, ...] = ()
    jurisdiction: str = "XX"


@dataclass(frozen=True, slots=True)
class SanctionsMatch:
    """Scored fuzzy hit against a watchlist entry."""

    entry_id: str
    list_source: str
    category: str
    matched_name: str
    score: float
    jurisdiction: str


@dataclass(frozen=True, slots=True)
class SanctionsScreeningResult:
    """Structured output of a counterparty sanctions/PEP screening check."""

    raw_query: str
    normalized_query: str
    matched: bool
    risk_tier: Literal["BLOCK_SANCTIONS", "REVIEW_PEP", "CLEAR"]
    top_score: float
    matches: list[SanctionsMatch] = field(default_factory=list)


# 100% synthetic test watchlist (zero real individuals or real entities)
SYNTHETIC_WATCHLIST: tuple[WatchlistEntry, ...] = (
    WatchlistEntry(
        entry_id="EU-SYN-001",
        list_source="EU_SANCTIONS_SYNTH",
        category="SANCTIONS",
        primary_name="Mule Aggregator Holdings",
        aliases=("Mule Aggregator", "Mule Agregator Ltd"),
        jurisdiction="CY",
    ),
    WatchlistEntry(
        entry_id="OFAC-SYN-002",
        list_source="OFAC_SDN_SYNTH",
        category="SANCTIONS",
        primary_name="Vektor Maritime Logistics",
        aliases=("Vector Maritime", "Vektor Shipping Co"),
        jurisdiction="PA",
    ),
    WatchlistEntry(
        entry_id="EU-SYN-003",
        list_source="EU_SANCTIONS_SYNTH",
        category="SANCTIONS",
        primary_name="Nordic Shell Clearing",
        aliases=("Nordic Clearing House", "Nordic Shell"),
        jurisdiction="LV",
    ),
    WatchlistEntry(
        entry_id="PEP-SYN-004",
        list_source="EU_PEP_SYNTH",
        category="PEP",
        primary_name="Viktor Kovalenko",
        aliases=("Kovalenko Viktor", "V. Kovalenko"),
        jurisdiction="UA",
    ),
    WatchlistEntry(
        entry_id="PEP-SYN-005",
        list_source="EU_PEP_SYNTH",
        category="PEP",
        primary_name="Aylin Demirsoy",
        aliases=("Demirsoy Aylin",),
        jurisdiction="TR",
    ),
)


def normalize_entity_name(raw_name: str) -> str:
    """Fold accents, transliterate Cyrillic, strip legal suffixes, and normalize spaces."""
    lowered = raw_name.strip().lower().translate(_CYRILLIC_TO_LATIN)
    decomposed = unicodedata.normalize("NFKD", lowered)
    ascii_only = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    cleaned = _NON_ALNUM_RE.sub(" ", ascii_only)
    stripped = _CORP_SUFFIX_RE.sub(" ", cleaned)
    return " ".join(stripped.split())


def jaro_winkler_similarity(s1: str, s2: str, *, prefix_scale: float = 0.1) -> float:
    """Compute Jaro-Winkler string similarity in `[0.0, 1.0]`."""
    if s1 == s2:
        return 1.0
    len1, len2 = len(s1), len(s2)
    if len1 == 0 or len2 == 0:
        return 0.0

    match_dist = max(0, max(len1, len2) // 2 - 1)
    s1_matches = [False] * len1
    s2_matches = [False] * len2

    matches = 0
    for i in range(len1):
        start = max(0, i - match_dist)
        end = min(i + match_dist + 1, len2)
        for j in range(start, end):
            if not s2_matches[j] and s1[i] == s2[j]:
                s1_matches[i] = True
                s2_matches[j] = True
                matches += 1
                break

    if matches == 0:
        return 0.0

    transpositions = 0
    k = 0
    for i in range(len1):
        if s1_matches[i]:
            while not s2_matches[k]:
                k += 1
            if s1[i] != s2[k]:
                transpositions += 1
            k += 1

    jaro = (matches / len1 + matches / len2 + (matches - transpositions / 2.0) / matches) / 3.0

    prefix = 0
    for c1, c2 in zip(s1, s2, strict=False):
        if c1 == c2 and prefix < 4:
            prefix += 1
        else:
            break

    return min(1.0, jaro + prefix * prefix_scale * (1.0 - jaro))


def _token_sort_similarity(norm_a: str, norm_b: str) -> float:
    """Order-invariant Jaro-Winkler similarity (catches `Surname Firstname` swaps)."""
    sorted_a = " ".join(sorted(norm_a.split()))
    sorted_b = " ".join(sorted(norm_b.split()))
    return max(
        jaro_winkler_similarity(norm_a, norm_b),
        jaro_winkler_similarity(sorted_a, sorted_b),
    )


def screen_counterparty(
    name: str,
    *,
    country_code: str = "",
    threshold: float = 0.84,
    watchlist: tuple[WatchlistEntry, ...] = SYNTHETIC_WATCHLIST,
) -> SanctionsScreeningResult:
    """Screen a counterparty name against the synthetic OFAC/EU sanctions & PEP watchlist."""
    norm_query = normalize_entity_name(name)
    if not norm_query:
        return SanctionsScreeningResult(
            raw_query=name,
            normalized_query="",
            matched=False,
            risk_tier="CLEAR",
            top_score=0.0,
            matches=[],
        )

    hits: list[SanctionsMatch] = []
    upper_cc = country_code.strip().upper()
    for entry in watchlist:
        candidates = (entry.primary_name, *entry.aliases)
        best_score = 0.0
        best_name = entry.primary_name
        for candidate in candidates:
            norm_cand = normalize_entity_name(candidate)
            score = _token_sort_similarity(norm_query, norm_cand)
            if upper_cc and upper_cc == entry.jurisdiction and score >= 0.78:
                score = min(1.0, score + 0.03)
            if score > best_score:
                best_score = score
                best_name = candidate

        if best_score >= threshold:
            hits.append(
                SanctionsMatch(
                    entry_id=entry.entry_id,
                    list_source=entry.list_source,
                    category=entry.category,
                    matched_name=best_name,
                    score=round(best_score, 4),
                    jurisdiction=entry.jurisdiction,
                )
            )

    hits.sort(key=lambda h: h.score, reverse=True)
    top_score = hits[0].score if hits else 0.0
    if any(h.category == "SANCTIONS" for h in hits):
        tier: Literal["BLOCK_SANCTIONS", "REVIEW_PEP", "CLEAR"] = "BLOCK_SANCTIONS"
    elif hits:
        tier = "REVIEW_PEP"
    else:
        tier = "CLEAR"

    return SanctionsScreeningResult(
        raw_query=name,
        normalized_query=norm_query,
        matched=bool(hits),
        risk_tier=tier,
        top_score=top_score,
        matches=hits,
    )
