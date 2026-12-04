"""Deterministic Sanctions & PEP fuzzy name screening (OFAC/EU watchlist pattern).

Pure Python stdlib implementation with NFKD diacritic folding, Cyrillic-to-Latin
transliteration, Jaro-Winkler similarity, and token-sort matching. Uses synthetic
non-PII test watchlist entries so the repository remains 100% privacy-safe.
"""

from __future__ import annotations

import random
import re
import unicodedata
from collections import Counter, defaultdict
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
    """Order-invariant token-level Jaro-Winkler similarity.

    Computes symmetric mean best-token Jaro-Winkler so `Surname Firstname` swaps and
    single-character typos score near `1.0`, while unrelated entities sharing only one
    generic prefix token (e.g. `Nordic Bakery` vs `Nordic Shell`) do not false-positive.
    """
    if norm_a == norm_b:
        return 1.0
    tokens_a = norm_a.split()
    tokens_b = norm_b.split()
    if not tokens_a or not tokens_b:
        return 0.0
    if len(tokens_a) == 1 and len(tokens_b) == 1:
        return jaro_winkler_similarity(tokens_a[0], tokens_b[0])

    a_to_b = sum(max(jaro_winkler_similarity(ta, tb) for tb in tokens_b) for ta in tokens_a) / len(
        tokens_a
    )
    b_to_a = sum(max(jaro_winkler_similarity(tb, ta) for ta in tokens_a) for tb in tokens_b) / len(
        tokens_b
    )
    return 0.5 * (a_to_b + b_to_a)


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


def _extract_trigrams(normalized: str) -> set[str]:
    padded = f" {normalized} "
    if len(padded) < 3:
        return {padded}
    return {padded[i : i + 3] for i in range(len(padded) - 2)}


_SYNTH_PREFIXES = (
    "Albatross",
    "Baltic",
    "Caspian",
    "Danube",
    "Eurasia",
    "Fjord",
    "Granite",
    "Helios",
    "Iberia",
    "Kestrel",
    "Levant",
    "Meridian",
    "Nimbus",
    "Orion",
    "Pannonia",
    "Quartz",
    "Rhine",
    "Solstice",
    "Taurus",
    "Vanguard",
    "Zephyr",
    "Atlas",
    "Boreal",
    "Cobalt",
    "Delta",
)
_SYNTH_ROOTS = (
    "Freight",
    "Capital",
    "Ventures",
    "Commodities",
    "Energy",
    "Charter",
    "Metals",
    "Marine",
    "Transit",
    "Resources",
    "Logistics",
    "Exchange",
    "Advisory",
    "Partners",
    "Industries",
    "Global",
    "Systems",
    "Finance",
    "Bridge",
    "Supply",
)
_SYNTH_JURISDICTIONS = ("CY", "PA", "LV", "MT", "AE", "TR", "UA", "LU", "CH", "SG")


def generate_synthetic_watchlist(
    size: int = 10_000,
    *,
    seed: int = 42,
) -> tuple[WatchlistEntry, ...]:
    """Generate a deterministic N-entry synthetic OFAC/EU watchlist (zero real PII)."""
    rng = random.Random(seed)  # noqa: S311
    entries: list[WatchlistEntry] = list(SYNTHETIC_WATCHLIST)
    idx = len(entries) + 1
    while len(entries) < size:
        p1 = _SYNTH_PREFIXES[rng.randrange(len(_SYNTH_PREFIXES))]
        r1 = _SYNTH_ROOTS[rng.randrange(len(_SYNTH_ROOTS))]
        code = f"{idx:05d}"
        primary = f"{p1} {r1} {code}"
        alias = f"{r1} {p1} {code}"
        cat: Literal["SANCTIONS", "PEP"] = "SANCTIONS" if idx % 4 != 0 else "PEP"
        src: Literal["EU_SANCTIONS_SYNTH", "OFAC_SDN_SYNTH", "EU_PEP_SYNTH"] = (
            "EU_PEP_SYNTH"
            if cat == "PEP"
            else ("EU_SANCTIONS_SYNTH" if idx % 2 == 0 else "OFAC_SDN_SYNTH")
        )
        entries.append(
            WatchlistEntry(
                entry_id=f"SYN-{code}",
                list_source=src,
                category=cat,
                primary_name=primary,
                aliases=(alias,),
                jurisdiction=_SYNTH_JURISDICTIONS[idx % len(_SYNTH_JURISDICTIONS)],
            )
        )
        idx += 1
    return tuple(entries[:size])


class IndexedSanctionsScreener:
    """Character-trigram blocking index for sub-5ms fuzzy screening at 10,000+ watchlist scale."""

    def __init__(
        self,
        watchlist: tuple[WatchlistEntry, ...] = SYNTHETIC_WATCHLIST,
        *,
        max_candidates: int = 64,
    ) -> None:
        self._watchlist = watchlist
        self._max_candidates = max(8, max_candidates)
        self._normalized_names: list[tuple[tuple[str, str], ...]] = []
        self._trigram_index: dict[str, list[int]] = defaultdict(list)

        for entry_idx, entry in enumerate(watchlist):
            raw_names = (entry.primary_name, *entry.aliases)
            norm_pairs = tuple((raw, normalize_entity_name(raw)) for raw in raw_names)
            self._normalized_names.append(norm_pairs)
            entry_trigrams: set[str] = set()
            for _, norm in norm_pairs:
                if norm:
                    entry_trigrams.update(_extract_trigrams(norm))
            for tg in entry_trigrams:
                self._trigram_index[tg].append(entry_idx)

    @property
    def watchlist_size(self) -> int:
        return len(self._watchlist)

    def screen(
        self,
        name: str,
        *,
        country_code: str = "",
        threshold: float = 0.84,
    ) -> SanctionsScreeningResult:
        """Screen a counterparty using trigram candidate blocking + Jaro-Winkler verification."""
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

        query_trigrams = _extract_trigrams(norm_query)
        overlap: Counter[int] = Counter()
        for tg in query_trigrams:
            for entry_idx in self._trigram_index.get(tg, ()):
                overlap[entry_idx] += 1

        candidate_idxs = [
            idx for idx, count in overlap.most_common(self._max_candidates) if count >= 2
        ]

        hits: list[SanctionsMatch] = []
        upper_cc = country_code.strip().upper()
        for entry_idx in candidate_idxs:
            entry = self._watchlist[entry_idx]
            best_score = 0.0
            best_name = entry.primary_name
            for raw_cand, norm_cand in self._normalized_names[entry_idx]:
                score = _token_sort_similarity(norm_query, norm_cand)
                if upper_cc and upper_cc == entry.jurisdiction and score >= 0.78:
                    score = min(1.0, score + 0.03)
                if score > best_score:
                    best_score = score
                    best_name = raw_cand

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
