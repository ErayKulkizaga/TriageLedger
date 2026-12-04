"""ISO 20022 `pacs.008` XML parser (XXE-hardened) and UNODC `goAML` SAR XML exporter.

Uses Python's standard library `xml.etree.ElementTree` with strict pre-parse rejection of
`<!DOCTYPE` / `<!ENTITY` declarations and payload size caps to prevent XXE and XML bomb
attacks without adding third-party XML dependencies.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET  # nosec B405 - guarded by explicit DTD/ENTITY rejection
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from typing import Any

_MAX_XML_BYTES = 65_536
_FORBIDDEN_XML_RE = re.compile(rb"<!\s*(DOCTYPE|ENTITY)\b", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class Pacs008Transfer:
    """Canonical structured wire transfer parsed from an ISO 20022 `pacs.008` document."""

    message_id: str
    end_to_end_id: str
    amount_minor: int
    currency: str
    debtor_name: str
    debtor_iban: str
    creditor_name: str
    creditor_iban: str
    remittance_memo: str


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _find_child(elem: ET.Element | None, local_name: str) -> ET.Element | None:
    if elem is None:
        return None
    for child in elem:
        if _strip_ns(child.tag) == local_name:
            return child
    return None


def _find_path(root: ET.Element, *path: str) -> ET.Element | None:
    cur: ET.Element | None = root
    for segment in path:
        cur = _find_child(cur, segment)
        if cur is None:
            return None
    return cur


def _text_or_empty(elem: ET.Element | None) -> str:
    return elem.text.strip() if elem is not None and elem.text else ""


def parse_pacs008_xml(xml_payload: bytes | str) -> Pacs008Transfer:
    """Safely parse an ISO 20022 `pacs.008` (`FIToFICstmrCdtTrf`) XML payment message."""
    raw = xml_payload.encode("utf-8") if isinstance(xml_payload, str) else xml_payload
    if len(raw) == 0:
        raise ValueError("Empty XML payload.")
    if len(raw) > _MAX_XML_BYTES:
        raise ValueError(f"XML payload exceeds {_MAX_XML_BYTES} byte limit.")
    if _FORBIDDEN_XML_RE.search(raw):
        raise ValueError("DTD and ENTITY declarations are forbidden (XXE protection).")

    try:
        root = ET.fromstring(raw)  # noqa: S314
    except ET.ParseError as exc:
        raise ValueError(f"Malformed ISO 20022 XML: {exc}") from exc

    found_tx_root = _find_path(root, "FIToFICstmrCdtTrf")
    tx_root = found_tx_root if found_tx_root is not None else root
    msg_id = _text_or_empty(_find_path(tx_root, "GrpHdr", "MsgId"))
    tx_info = _find_path(tx_root, "CdtTrfTxInf")
    if tx_info is None:
        raise ValueError("Missing required ISO 20022 <CdtTrfTxInf> element.")

    end_to_end_id = _text_or_empty(_find_path(tx_info, "PmtId", "EndToEndId"))
    amt_el = _find_path(tx_info, "IntrBkSttlmAmt")
    if amt_el is None or not (amt_el.text and amt_el.text.strip()):
        raise ValueError("Missing required <IntrBkSttlmAmt> element.")

    currency = (amt_el.attrib.get("Ccy") or "").strip().upper()
    if len(currency) != 3 or not currency.isalpha():
        raise ValueError("Invalid or missing 3-letter ISO 4217 currency attribute `Ccy`.")

    try:
        dec_amt = Decimal(amt_el.text.strip())
    except InvalidOperation as exc:
        raise ValueError("Invalid decimal value in <IntrBkSttlmAmt>.") from exc
    if not dec_amt.is_finite() or dec_amt <= 0 or dec_amt > Decimal("999999999999.99"):
        raise ValueError(
            "Settlement amount must be finite, strictly positive, and within ISO 20022 bounds."
        )

    scaled = dec_amt * Decimal("100")
    if scaled != int(scaled):
        raise ValueError("Settlement amount supports at most 2 decimal places (minor units).")
    amount_minor = int(scaled)

    debtor_name = _text_or_empty(_find_path(tx_info, "Dbtr", "Nm"))
    debtor_iban = _text_or_empty(_find_path(tx_info, "DbtrAcct", "Id", "IBAN"))
    creditor_name = _text_or_empty(_find_path(tx_info, "Cdtr", "Nm"))
    creditor_iban = _text_or_empty(_find_path(tx_info, "CdtrAcct", "Id", "IBAN"))
    remittance_memo = _text_or_empty(_find_path(tx_info, "RmtInf", "Ustrd"))

    if not msg_id or not end_to_end_id:
        raise ValueError("Missing required <MsgId> or <EndToEndId> identifier.")

    return Pacs008Transfer(
        message_id=msg_id,
        end_to_end_id=end_to_end_id,
        amount_minor=amount_minor,
        currency=currency,
        debtor_name=debtor_name,
        debtor_iban=debtor_iban,
        creditor_name=creditor_name,
        creditor_iban=creditor_iban,
        remittance_memo=remittance_memo,
    )


def export_goaml_sar_xml(case: dict[str, Any]) -> str:
    """Export a PII-masked, compliance-grounded UNODC `goAML`-aligned SAR XML document.

    All personal identifiers remain tokenized (`PIIVault` surrogates) so zero raw customer
    PII is exposed in sandbox exports.
    """
    report = ET.Element("report", attrib={"schema_version": "goAML-5.0-aligned"})
    ET.SubElement(report, "rentity_id").text = "TRIAGELEDGER-EU-SANDBOX"
    ET.SubElement(report, "submission_code").text = "E"
    ET.SubElement(report, "report_code").text = "STR"
    ET.SubElement(report, "entity_reference").text = str(case["case_id"]).upper()
    ET.SubElement(report, "submission_date").text = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    ET.SubElement(report, "currency_code_local").text = "EUR"

    reason_el = ET.SubElement(report, "reason")
    reason_el.text = str(case.get("risk_summary", ""))

    action_el = ET.SubElement(report, "action")
    action_el.text = str(case.get("final_action") or case.get("recommended_action", ""))

    tx_el = ET.SubElement(report, "transaction")
    ET.SubElement(tx_el, "transactionnumber").text = f"HOLD-{int(case['hold_id'])}"
    ET.SubElement(tx_el, "internal_ref_number").text = f"ALERT-{int(case['alert_id'])}"
    ET.SubElement(tx_el, "transaction_description").text = str(case.get("title", ""))
    ET.SubElement(tx_el, "amount_local").text = f"{int(case['amount_minor']) / 100:.2f}"
    ET.SubElement(tx_el, "risk_score_calibrated").text = f"{float(case['risk_score']):.4f}"
    ET.SubElement(tx_el, "routing_band").text = str(case.get("routing_band", ""))

    originator = ET.SubElement(tx_el, "t_from_my_client")
    ET.SubElement(originator, "from_subject_token").text = str(case.get("masked_subject", ""))
    ET.SubElement(originator, "from_iban_token").text = str(case.get("masked_iban", ""))

    indicators = ET.SubElement(report, "report_indicators")
    for drv in case.get("shap_drivers", []):
        ind = ET.SubElement(indicators, "indicator")
        ind.text = f"{drv['code']}: {drv['label']} (SHAP {float(drv['weight']):+.2f})"

    grounds = ET.SubElement(report, "regulatory_grounds")
    for cite in case.get("regulatory_citations", []):
        ET.SubElement(grounds, "celex_provision").text = str(cite)

    narrative = ET.SubElement(report, "sar_5w_narrative")
    for key, val in dict(case.get("sar_5w_narrative", {})).items():
        ET.SubElement(narrative, str(key)).text = str(val)

    audit = ET.SubElement(report, "cryptographic_audit")
    ET.SubElement(audit, "status").text = str(case.get("status", ""))
    ET.SubElement(audit, "sha256_entry_hash").text = str(
        case.get("audit_entry_hash") or "PENDING_HITL_SIGNOFF"
    )

    ET.indent(report, space="  ")
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(report, encoding="unicode")


@dataclass(frozen=True, slots=True)
class Camt053Entry:
    """Single booked entry parsed from an ISO 20022 `camt.053` bank statement."""

    entry_ref: str
    end_to_end_id: str
    amount_minor: int
    currency: str
    credit_debit: str
    booking_date: str
    remittance_info: str


@dataclass(frozen=True, slots=True)
class Camt053Statement:
    """Parsed ISO 20022 `camt.053` (`BkToCstmrStmt`) bank-to-customer statement."""

    message_id: str
    statement_id: str
    account_iban: str
    entries: list[Camt053Entry]


def parse_camt053_xml(xml_payload: bytes | str) -> Camt053Statement:
    """Safely parse an ISO 20022 `camt.053` (`BkToCstmrStmt`) XML statement for 3-way recon."""
    raw = xml_payload.encode("utf-8") if isinstance(xml_payload, str) else xml_payload
    if len(raw) == 0:
        raise ValueError("Empty XML payload.")
    if len(raw) > _MAX_XML_BYTES:
        raise ValueError(f"XML payload exceeds {_MAX_XML_BYTES} byte limit.")
    if _FORBIDDEN_XML_RE.search(raw):
        raise ValueError("DTD and ENTITY declarations are forbidden (XXE protection).")

    try:
        root = ET.fromstring(raw)  # noqa: S314
    except ET.ParseError as exc:
        raise ValueError(f"Malformed ISO 20022 camt.053 XML: {exc}") from exc

    stmt_root = _find_path(root, "BkToCstmrStmt")
    container = stmt_root if stmt_root is not None else root
    msg_id = _text_or_empty(_find_path(container, "GrpHdr", "MsgId"))
    stmt_el = _find_path(container, "Stmt")
    if stmt_el is None:
        raise ValueError("Missing required ISO 20022 <Stmt> element.")

    stmt_id = _text_or_empty(_find_path(stmt_el, "Id"))
    acct_iban = _text_or_empty(_find_path(stmt_el, "Acct", "Id", "IBAN"))
    if not msg_id or not stmt_id:
        raise ValueError("Missing required <MsgId> or <Stmt><Id> identifier.")

    entries: list[Camt053Entry] = []
    for child in stmt_el:
        if _strip_ns(child.tag) != "Ntry":
            continue
        amt_el = _find_child(child, "Amt")
        if amt_el is None or not (amt_el.text and amt_el.text.strip()):
            raise ValueError("Missing required <Amt> element in <Ntry>.")
        currency = (amt_el.attrib.get("Ccy") or "").strip().upper()
        if len(currency) != 3 or not currency.isalpha():
            raise ValueError("Invalid or missing 3-letter ISO 4217 currency attribute `Ccy`.")

        try:
            dec_amt = Decimal(amt_el.text.strip())
        except InvalidOperation as exc:
            raise ValueError("Invalid decimal value in <Ntry><Amt>.") from exc
        if not dec_amt.is_finite() or dec_amt <= 0 or dec_amt > Decimal("999999999999.99"):
            raise ValueError(
                "Entry amount must be finite, strictly positive, and within ISO 20022 bounds."
            )
        scaled = dec_amt * Decimal("100")
        if scaled != int(scaled):
            raise ValueError("Entry amount supports at most 2 decimal places (minor units).")

        cdt_dbt = _text_or_empty(_find_child(child, "CdtDbtInd")).upper() or "CRDT"
        if cdt_dbt not in {"CRDT", "DBIT"}:
            raise ValueError(f"Invalid <CdtDbtInd> value: {cdt_dbt!r}")

        entry_ref = _text_or_empty(_find_child(child, "NtryRef"))
        e2e = _text_or_empty(_find_path(child, "NtryDtls", "TxDtls", "Refs", "EndToEndId"))
        ref_id = e2e or entry_ref
        if not ref_id:
            raise ValueError("Each <Ntry> must contain <EndToEndId> or <NtryRef>.")

        booking_date = _text_or_empty(_find_path(child, "BookgDt", "Dt"))
        rmt = _text_or_empty(_find_path(child, "NtryDtls", "TxDtls", "RmtInf", "Ustrd"))
        entries.append(
            Camt053Entry(
                entry_ref=entry_ref or ref_id,
                end_to_end_id=ref_id,
                amount_minor=int(scaled),
                currency=currency,
                credit_debit=cdt_dbt,
                booking_date=booking_date,
                remittance_info=rmt,
            )
        )

    return Camt053Statement(
        message_id=msg_id,
        statement_id=stmt_id,
        account_iban=acct_iban,
        entries=entries,
    )
