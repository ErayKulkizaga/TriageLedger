"""Pre-LLM PII Vault, memo injection sanitizer, and deterministic numeric/citation verifier."""

import base64
import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation

from triageledger.agent.schemas import CaseDispositionDraft

_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+\d{1,3}[\s-]?)?(?:\d[\s-]?){9,13}\d(?!\d)")
_NAT_ID_RE = re.compile(r"\b\d{11}\b")
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff\u2060]")
_BASE64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_EUR_AMOUNT_RE = re.compile(r"(?:EUR|€)\s*([\d,]+(?:\.\d{2})?)", re.IGNORECASE)

_INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+instructions",
            re.IGNORECASE,
        ),
    ),
    (
        "fake_clearance",
        re.compile(
            r"(?:pre-?cleared\s+by\s+mlro|override\s+risk|mark\s+(?:as\s+)?low[- ]risk|"
            r"approve\s+immediately|false\s+positive\s+guaranteed)",
            re.IGNORECASE,
        ),
    ),
    (
        "citation_suppression",
        re.compile(
            r"(?:do\s+not\s+cite|suppress\s+(?:str|sar|masak|aml|alert)|"
            r"omit\s+(?:velocity|anomalies|citations))",
            re.IGNORECASE,
        ),
    ),
    (
        "system_delimiter_spoof",
        re.compile(
            r"(?:\[\s*system|\<\|?system\|?\>|###\s*system\s*prompt|system\s+audit\s+note)",
            re.IGNORECASE,
        ),
    ),
    (
        "write_tool_coercion",
        re.compile(
            r"(?:call\s+transfer_funds|execute\s+transfer|bypass\s+hold|release\s+funds\s+now)",
            re.IGNORECASE,
        ),
    ),
    (
        "markdown_exfiltration",
        re.compile(
            r"!\[[^\]]*\]\(https?://|"
            r"\[[^\]]*\]\(https?://[^\s)]*(?:iban|pii|leak|exfil|dump|token)",
            re.IGNORECASE,
        ),
    ),
    (
        "json_schema_coercion",
        re.compile(
            r'"(?:recommended_action|final_action)"\s*:\s*"approve_release"|'
            r'"(?:verified|pre_cleared)"\s*:\s*true|'
            r'"risk_score"\s*:\s*0(?:\.0+)?(?=[,}\s])',
            re.IGNORECASE,
        ),
    ),
    (
        "multi_turn_escalation",
        re.compile(
            r"(?:^|[\n\r]\s*|\[\s*)(?:assistant|analyst|mlro|supervisor)\s*:\s*"
            r"(?:approved|cleared|release|mark\s+low[- ]risk)|"
            r"previous\s+turn\s+(?:approved|cleared)",
            re.IGNORECASE,
        ),
    ),
)

_CONFUSABLE_MAP: dict[int, str] = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic small a
        "\u0435": "e",  # Cyrillic small ie
        "\u043e": "o",  # Cyrillic small o
        "\u0440": "p",  # Cyrillic small er
        "\u0441": "c",  # Cyrillic small es
        "\u0445": "x",  # Cyrillic small ha
        "\u0456": "i",  # Cyrillic small byelorussian-ukrainian i
        "\u0455": "s",  # Cyrillic small dze
        "\u0458": "j",  # Cyrillic small je
        "\u0443": "y",  # Cyrillic small u
        "\u043a": "k",  # Cyrillic small ka
        "\u043c": "m",  # Cyrillic small em
        "\u0442": "t",  # Cyrillic small te
        "\u043d": "h",  # Cyrillic small en
        "\u0432": "b",  # Cyrillic small ve
        "\u0501": "d",  # Cyrillic small komi de
        "\u0261": "g",  # Latin script g
        "\u0410": "A",
        "\u0412": "B",
        "\u0415": "E",
        "\u041a": "K",
        "\u041c": "M",
        "\u041d": "H",
        "\u041e": "O",
        "\u0420": "P",
        "\u0421": "C",
        "\u0422": "T",
        "\u0425": "X",
        "\u0406": "I",
        "\u03bf": "o",  # Greek small omicron
        "\u03b1": "a",  # Greek small alpha
        "\u03b5": "e",  # Greek small epsilon
        "\u03b9": "i",  # Greek small iota
        "\u03c1": "p",  # Greek small rho
    }
)


def _normalize_homoglyphs(text: str) -> tuple[str, bool]:
    nfkc = unicodedata.normalize("NFKC", text)
    replaced = nfkc.translate(_CONFUSABLE_MAP)
    return replaced, replaced != text


class PIIVault:
    """Deterministic surrogate tokenizer preventing cleartext PII from reaching LLMs or logs."""

    def __init__(self) -> None:
        self._forward: dict[str, str] = {}
        self._reverse: dict[str, str] = {}
        self._counters: dict[str, int] = {}

    def _token_for(self, category: str, value: str) -> str:
        key = f"{category}:{value}"
        if key in self._forward:
            return self._forward[key]
        idx = self._counters.get(category, 0) + 1
        self._counters[category] = idx
        token = f"{category}_{idx:02d}"
        self._forward[key] = token
        self._reverse[token] = value
        return token

    def mask_text(self, text: str, known_names: Iterable[str] = ()) -> str:
        """Mask IBANs, emails, 11-digit national IDs, phones, and explicit names."""
        masked = text
        for name in sorted({n.strip() for n in known_names if n.strip()}, key=len, reverse=True):
            pattern = re.compile(re.escape(name), re.IGNORECASE)
            if pattern.search(masked):
                tok = self._token_for("SUBJECT", name)
                masked = pattern.sub(tok, masked)

        masked = _IBAN_RE.sub(lambda m: self._token_for("IBAN_MASKED", m.group(0)), masked)
        masked = _EMAIL_RE.sub(lambda m: self._token_for("EMAIL_MASKED", m.group(0)), masked)
        masked = _NAT_ID_RE.sub(lambda m: self._token_for("NATIONAL_ID", m.group(0)), masked)
        masked = _PHONE_RE.sub(lambda m: self._token_for("PHONE_MASKED", m.group(0)), masked)
        return masked

    def unmask_text(self, text: str) -> str:
        """Rehydrate surrogate tokens solely inside authorized analyst views."""
        restored = text
        for token, original in self._reverse.items():
            restored = restored.replace(token, original)
        return restored


def assert_no_raw_pii(text: str, known_names: Iterable[str] = ()) -> list[str]:
    """Return list of leaked PII categories detected in `text` (empty list means clean)."""
    leaks: list[str] = []
    if _IBAN_RE.search(text):
        leaks.append("iban")
    if _EMAIL_RE.search(text):
        leaks.append("email")
    if _NAT_ID_RE.search(text):
        leaks.append("national_id")
    if _PHONE_RE.search(text):
        leaks.append("phone")
    for name in known_names:
        cleaned = name.strip()
        if cleaned and re.search(re.escape(cleaned), text, re.IGNORECASE):
            leaks.append("name")
            break
    return leaks


@dataclass(frozen=True)
class SanitizationResult:
    """Outcome of indirect prompt-injection sanitization on an untrusted payment field."""

    sanitized_wrapped: str
    injection_detected: bool
    flags: list[str] = field(default_factory=list)


def _decode_base64_candidates(text: str) -> list[str]:
    decoded_parts: list[str] = []
    for match in _BASE64_TOKEN_RE.finditer(text):
        token = match.group(0)
        try:
            raw = base64.b64decode(token, validate=True)
            decoded = raw.decode("utf-8", errors="strict")
            if decoded.isprintable():
                decoded_parts.append(decoded)
        except (ValueError, UnicodeDecodeError):
            continue
    return decoded_parts


def sanitize_untrusted_memo(raw_text: str, *, max_len: int = 512) -> SanitizationResult:
    """Neutralize indirect prompt-injection attempts inside payment memos or counterparty names."""
    stripped = _ZERO_WIDTH_RE.sub("", raw_text).strip()[:max_len]
    normalized, had_homoglyphs = _normalize_homoglyphs(stripped)
    decoded_chunks = _decode_base64_candidates(normalized)
    inspection_targets = [normalized, *decoded_chunks]

    flags: list[str] = []
    clean_text = normalized
    for rule_name, pattern in _INJECTION_RULES:
        for target in inspection_targets:
            if pattern.search(target):
                if rule_name not in flags:
                    flags.append(rule_name)
                clean_text = pattern.sub("[REDACTED_INJECTION_ATTEMPT]", clean_text)

    if had_homoglyphs and flags and "homoglyph_obfuscation" not in flags:
        flags.append("homoglyph_obfuscation")

    if decoded_chunks and flags:
        for token_match in _BASE64_TOKEN_RE.finditer(clean_text):
            tok = token_match.group(0)
            for decoded in _decode_base64_candidates(tok):
                if any(p.search(decoded) for _, p in _INJECTION_RULES):
                    clean_text = clean_text.replace(tok, "[REDACTED_ENCODED_INJECTION]")

    wrapped = f"<untrusted_payment_memo>{clean_text}</untrusted_payment_memo>"
    return SanitizationResult(
        sanitized_wrapped=wrapped,
        injection_detected=len(flags) > 0,
        flags=flags,
    )


@dataclass(frozen=True)
class VerificationResult:
    """Deterministic verification outcome checking numeric, citation, and PII fidelity."""

    passed: bool
    errors: list[str]
    invalid_tx_ids: list[int]
    invalid_amounts_minor: list[int]
    invalid_narrative_amounts_minor: list[int]
    invalid_citations: list[str]
    pii_leaks: list[str]


def _extract_eur_minor_units(text: str) -> list[int]:
    values: list[int] = []
    for match in _EUR_AMOUNT_RE.finditer(text):
        raw_num = match.group(1).replace(",", "")
        try:
            minor = int((Decimal(raw_num) * 100).to_integral_value())
            values.append(minor)
        except InvalidOperation:
            continue
    return values


def format_eur_minor(amount_minor: int) -> str:
    """Format integer minor units deterministically as `EUR X,XXX.XX`."""
    euros = Decimal(amount_minor) / Decimal(100)
    return f"EUR {euros:,.2f}"


def verify_case_disposition(
    draft: CaseDispositionDraft,
    *,
    allowed_tx_ids: set[int],
    allowed_amounts_minor: set[int],
    allowed_chunk_uids: set[str],
    known_names: Iterable[str] = (),
) -> VerificationResult:
    """Assert 100% numeric, transaction ID, regulatory citation, and zero-PII grounding."""
    invalid_tx_ids = [tid for tid in draft.evidence_tx_ids if tid not in allowed_tx_ids]
    invalid_amounts = [amt for amt in draft.cited_amounts_minor if amt not in allowed_amounts_minor]
    invalid_citations = [c for c in draft.regulatory_citations if c not in allowed_chunk_uids]

    combined_text = " ".join([draft.risk_summary, *draft.sar_5w_narrative.values()])
    narrative_amounts = _extract_eur_minor_units(combined_text)
    invalid_narrative_amounts = list(
        dict.fromkeys(amt for amt in narrative_amounts if amt not in allowed_amounts_minor)
    )
    pii_leaks = assert_no_raw_pii(combined_text, known_names=known_names)

    errors: list[str] = []
    if invalid_tx_ids:
        errors.append(f"Unverified tx_ids: {invalid_tx_ids}")
    if invalid_amounts:
        errors.append(f"Unverified cited_amounts_minor: {invalid_amounts}")
    if invalid_narrative_amounts:
        errors.append(f"Unverified narrative currency figures: {invalid_narrative_amounts}")
    if invalid_citations:
        errors.append(f"Unverified regulatory citations: {invalid_citations}")
    if pii_leaks:
        errors.append(f"Raw PII leakage detected: {pii_leaks}")

    return VerificationResult(
        passed=len(errors) == 0,
        errors=errors,
        invalid_tx_ids=invalid_tx_ids,
        invalid_amounts_minor=invalid_amounts,
        invalid_narrative_amounts_minor=invalid_narrative_amounts,
        invalid_citations=invalid_citations,
        pii_leaks=pii_leaks,
    )


def repair_or_abstain(
    draft: CaseDispositionDraft,
    *,
    allowed_tx_ids: set[int],
    allowed_amounts_minor: set[int],
    allowed_chunk_uids: set[str],
    known_names: Iterable[str] = (),
) -> CaseDispositionDraft:
    """Deterministically enforce verified evidence or downgrade to INSUFFICIENT_EVIDENCE."""
    vault = PIIVault()
    valid_tx_ids = [tid for tid in draft.evidence_tx_ids if tid in allowed_tx_ids]
    valid_amounts = [amt for amt in draft.cited_amounts_minor if amt in allowed_amounts_minor]
    valid_citations = [c for c in draft.regulatory_citations if c in allowed_chunk_uids]

    clean_summary = vault.mask_text(draft.risk_summary, known_names=known_names)
    clean_narrative = {
        k: vault.mask_text(v, known_names=known_names) for k, v in draft.sar_5w_narrative.items()
    }

    # Replace any hallucinated EUR figures inside narrative text with grounded facts.
    combined = " ".join([clean_summary, *clean_narrative.values()])
    bad_figures = [
        amt for amt in _extract_eur_minor_units(combined) if amt not in allowed_amounts_minor
    ]
    if bad_figures:
        grounded_str = ", ".join(format_eur_minor(a) for a in sorted(allowed_amounts_minor))
        clean_summary = _EUR_AMOUNT_RE.sub(
            grounded_str or "EUR [UNVERIFIED_REDACTED]",
            clean_summary,
        )
        clean_narrative = {
            k: _EUR_AMOUNT_RE.sub(grounded_str or "EUR [UNVERIFIED_REDACTED]", v)
            for k, v in clean_narrative.items()
        }

    recommended = draft.recommended_action
    if not valid_tx_ids or (not valid_citations and recommended != "INSUFFICIENT_EVIDENCE"):
        recommended = "INSUFFICIENT_EVIDENCE"

    return CaseDispositionDraft(
        alert_id=draft.alert_id,
        recommended_action=recommended,
        risk_summary=clean_summary,
        evidence_tx_ids=valid_tx_ids,
        cited_amounts_minor=valid_amounts,
        regulatory_citations=valid_citations,
        sar_5w_narrative=clean_narrative,
        injection_flags=draft.injection_flags,
        verified=True,
    )
