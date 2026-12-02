"""Official EUR-Lex CC BY 4.0 corpus loader and hierarchical cross-reference extractor."""

import json
import re
from dataclasses import dataclass
from pathlib import Path

_ART_REF_PATTERN = re.compile(r"\bArticle\s+(\d+)\b", re.IGNORECASE)
_ANNEX_5B_PATTERN = re.compile(r"\bAnnex\s+III\s+Point\s+5\(b\)", re.IGNORECASE)


@dataclass(frozen=True)
class RegulationChunkInput:
    """Single article or annex clause ready for vector + lexical indexing."""

    chunk_uid: str
    celex_id: str
    regulation_name: str
    jurisdiction: str
    article_ref: str
    title: str
    body_text: str
    source_url: str
    referenced_articles: list[str]


def extract_cross_references(
    body_text: str,
    celex_id: str,
    own_uid: str,
    valid_uids: set[str],
) -> list[str]:
    """Extract referenced article/annex chunk UIDs within the same regulation."""
    refs: list[str] = []
    seen: set[str] = set()

    for match in _ART_REF_PATTERN.finditer(body_text):
        candidate = f"{celex_id}:Art-{match.group(1)}"
        if candidate != own_uid and candidate in valid_uids and candidate not in seen:
            seen.add(candidate)
            refs.append(candidate)

    if _ANNEX_5B_PATTERN.search(body_text):
        candidate = f"{celex_id}:Annex-III-5b"
        if candidate != own_uid and candidate in valid_uids and candidate not in seen:
            seen.add(candidate)
            refs.append(candidate)

    return refs


def load_eu_corpus(corpus_dir: Path = Path("data/regulations/eu")) -> list[RegulationChunkInput]:
    """Load all official EUR-Lex JSON files and resolve intra-regulation cross-references."""
    raw_items: list[dict[str, str]] = []
    valid_uids: set[str] = set()

    for json_path in sorted(corpus_dir.glob("*.json")):
        payload = json.loads(json_path.read_text(encoding="utf-8"))
        celex_id = str(payload["celex_id"])
        reg_name = str(payload["regulation_name"])
        jurisdiction = str(payload.get("jurisdiction", "EU"))
        source_url = str(payload["source_url"])
        for art in payload["articles"]:
            art_ref = str(art["article_ref"])
            uid = f"{celex_id}:{art_ref}"
            valid_uids.add(uid)
            raw_items.append(
                {
                    "chunk_uid": uid,
                    "celex_id": celex_id,
                    "regulation_name": reg_name,
                    "jurisdiction": jurisdiction,
                    "article_ref": art_ref,
                    "title": str(art["title"]),
                    "body_text": str(art["body_text"]),
                    "source_url": source_url,
                }
            )

    chunks: list[RegulationChunkInput] = []
    for item in raw_items:
        refs = extract_cross_references(
            item["body_text"],
            item["celex_id"],
            item["chunk_uid"],
            valid_uids,
        )
        chunks.append(
            RegulationChunkInput(
                chunk_uid=item["chunk_uid"],
                celex_id=item["celex_id"],
                regulation_name=item["regulation_name"],
                jurisdiction=item["jurisdiction"],
                article_ref=item["article_ref"],
                title=item["title"],
                body_text=item["body_text"],
                source_url=item["source_url"],
                referenced_articles=refs,
            )
        )
    return chunks
