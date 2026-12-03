"""FastAPI router rendering the zero-build `/workbench` analyst UI and HITL actions."""

import html
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

from triageledger.agent.schemas import HumanDecision
from triageledger.workbench.service import WorkbenchService

router = APIRouter(prefix="/workbench", tags=["workbench"])

_WORKBENCH_CSS = """
    body {
      font-family: system-ui, -apple-system, sans-serif;
      background: #0b1220;
      color: #e2e8f0;
      margin: 0;
      padding: 24px;
    }
    .wrap { max-width: 1120px; margin: 0 auto; }
    .top {
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-bottom: 1px solid #1e293b;
      padding-bottom: 16px;
      margin-bottom: 24px;
    }
    .card {
      background: #111a2e;
      border: 1px solid #24324d;
      border-radius: 12px;
      padding: 20px;
      margin-bottom: 20px;
    }
    .card-head {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 12px;
    }
    .grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 16px;
      margin-top: 12px;
    }
    .badge {
      background: #1d4ed8;
      color: #fff;
      font-size: 12px;
      padding: 3px 8px;
      border-radius: 6px;
    }
    .status {
      background: #0f766e;
      color: #fff;
      font-size: 12px;
      padding: 4px 10px;
      border-radius: 6px;
      font-weight: 600;
    }
    .pill {
      display: inline-block;
      font-size: 11px;
      padding: 3px 8px;
      border-radius: 999px;
      margin: 2px;
    }
    .pill.danger { background: #7f1d1d; color: #fecaca; }
    .pill.ok { background: #14532d; color: #bbf7d0; }
    .pill.cite { background: #1e293b; border: 1px solid #475569; color: #93c5fd; }
    pre {
      white-space: pre-wrap;
      word-break: break-word;
      padding: 10px;
      border-radius: 8px;
      font-size: 12px;
    }
    .diff-raw { background: #2c1215; border: 1px solid #7f1d1d; }
    .diff-safe { background: #0f291e; border: 1px solid #166534; }
    .audit-box {
      margin-top: 12px;
      padding: 10px;
      background: #0f172a;
      border: 1px dashed #334155;
      border-radius: 8px;
      font-size: 12px;
    }
    .actions { margin-top: 14px; display: flex; gap: 10px; }
    .btn {
      border: 0;
      border-radius: 8px;
      padding: 10px 14px;
      font-weight: 600;
      cursor: pointer;
    }
    .btn.approve { background: #16a34a; color: #fff; }
    .btn.void { background: #dc2626; color: #fff; }
    .btn:disabled { opacity: 0.45; cursor: not-allowed; }
    code { color: #93c5fd; }
"""

_WORKBENCH_SCRIPT = """
    async function decide(caseId, decision) {
      const resp = await fetch(`/workbench/cases/${caseId}/decide`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          decision,
          analyst_id: 'mlro-workbench-01',
          notes: 'Submitted via /workbench UI'
        })
      });
      const data = await resp.json();
      if (resp.ok) {
        document.getElementById(`status-${caseId}`).textContent = data.status;
        const auditBox = document.getElementById(`audit-${caseId}`);
        auditBox.textContent = `Sealed Audit Hash (#${data.audit_seq_no}): `;
        const codeEl = document.createElement('code');
        codeEl.textContent = String(data.audit_entry_hash || '');
        auditBox.appendChild(codeEl);
        document.querySelectorAll(`#card-${caseId} button`)
          .forEach(b => { b.disabled = true; });
      }
    }
"""


def _get_service(request: Request) -> WorkbenchService:
    svc = getattr(request.app.state, "workbench_service", None)
    if isinstance(svc, WorkbenchService):
        return svc
    svc = WorkbenchService()
    request.app.state.workbench_service = svc
    return svc


def _render_workbench_html(cases: list[dict[str, Any]]) -> str:
    cards_html: list[str] = []
    for case in cases:
        case_id = html.escape(str(case["case_id"]))
        title = html.escape(str(case["title"]))
        amount_eur = html.escape(str(case["amount_eur"]))
        risk_score = f"{float(case['risk_score']):.2f}"
        routing_band = html.escape(str(case["routing_band"]))
        masked_subject = html.escape(str(case["masked_subject"]))
        masked_iban = html.escape(str(case["masked_iban"]))
        raw_memo = html.escape(str(case["raw_memo"]))
        sanitized_memo = html.escape(str(case["sanitized_memo"]))
        risk_summary = html.escape(str(case["risk_summary"]))
        status_val = html.escape(str(case["status"]))
        rec_action = html.escape(str(case["recommended_action"]))

        flags_html = (
            " ".join(
                f'<span class="pill danger">{html.escape(str(f))}</span>'
                for f in case["injection_flags"]
            )
            or '<span class="pill ok">NO_INJECTION_DETECTED</span>'
        )

        cites_html = " ".join(
            f'<span class="pill cite">{html.escape(str(c))}</span>'
            for c in case["regulatory_citations"]
        )

        shap_items = "".join(
            f"<li><code>{html.escape(str(d['code']))}</code> — "
            f"{html.escape(str(d['label']))} <strong>({float(d['weight']):+.2f})</strong></li>"
            for d in case["shap_drivers"]
        )

        sar_items = "".join(
            f"<li><strong>{html.escape(str(k).upper())}:</strong> {html.escape(str(v))}</li>"
            for k, v in case["sar_5w_narrative"].items()
        )

        if case.get("audit_entry_hash"):
            seq_no = int(case["audit_seq_no"])
            entry_hash = html.escape(str(case["audit_entry_hash"]))
            audit_html = (
                f'<div class="audit-box">Sealed Audit Hash (#{seq_no}): '
                f"<code>{entry_hash}</code></div>"
            )
        else:
            audit_html = (
                f'<div class="audit-box" id="audit-{case_id}">'
                "Pending analyst HITL signature (LangGraph interrupt active)</div>"
            )

        disabled_attr = ' disabled="disabled"' if case["status"] != "AWAITING_HITL" else ""
        cards_html.append(
            f"""
            <article class="card" id="card-{case_id}">
              <header class="card-head">
                <div>
                  <span class="badge">{routing_band}</span>
                  <h2>{title}</h2>
                  <p class="meta">Case <code>{case_id}</code> · Hold #{int(case["hold_id"])} ·
                  <strong>{amount_eur}</strong> · Subject <code>{masked_subject}</code> ·
                  IBAN <code>{masked_iban}</code> · Risk <strong>{risk_score}</strong></p>
                </div>
                <span class="status" id="status-{case_id}">{status_val}</span>
              </header>

              <section class="grid">
                <div>
                  <h3>TreeSHAP Drivers &amp; Risk Summary</h3>
                  <p>{risk_summary}</p>
                  <ul>{shap_items}</ul>
                </div>
                <div>
                  <h3>Untrusted Memo Security Diff &amp; Guardrails</h3>
                  <div class="flags">{flags_html}</div>
                  <p class="label">Raw Untrusted Payload:</p>
                  <pre class="diff-raw">{raw_memo}</pre>
                  <p class="label">Sanitized Prompt Input:</p>
                  <pre class="diff-safe">{sanitized_memo}</pre>
                </div>
              </section>

              <section class="citations">
                <h3>Verified EUR-Lex Citations &amp; SAR 5-W Draft</h3>
                <div>{cites_html}</div>
                <p><strong>Copilot Recommendation:</strong> <code>{rec_action}</code>
                (Verifier Passed: <code>{str(case["verified"])}</code>)</p>
                <ul>{sar_items}</ul>
              </section>

              {audit_html}

              <footer class="actions">
                <button class="btn approve"
                  onclick="decide('{case_id}', 'APPROVE_RELEASE')"{disabled_attr}>
                  Approve &amp; Capture Hold
                </button>
                <button class="btn void"
                  onclick="decide('{case_id}', 'ESCALATE_SAR_AND_VOID')"{disabled_attr}>
                  Escalate SAR &amp; Void Hold
                </button>
              </footer>
            </article>
            """
        )

    joined_cards = "\n".join(cards_html)
    return (
        "<!doctype html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        "  <title>TriageLedger — Compliance Triage Workbench</title>\n"
        f"  <style>{_WORKBENCH_CSS}</style>\n"
        "</head>\n"
        "<body>\n"
        '  <div class="wrap">\n'
        '    <header class="top">\n'
        "      <div>\n"
        "        <h1>TriageLedger — Compliance Triage Workbench</h1>\n"
        "        <p>PIIVault Surrogate Masking · Guardrailed LangGraph HITL · "
        "EUR-Lex Hybrid RAG · SHA-256 Audit Seal</p>\n"
        "      </div>\n"
        '      <div><a href="/docs" style="color:#93c5fd;">OpenAPI /docs</a> · '
        '<a href="/metrics" style="color:#93c5fd;">Prometheus /metrics</a></div>\n'
        "    </header>\n"
        f"    {joined_cards}\n"
        "  </div>\n"
        f"  <script>{_WORKBENCH_SCRIPT}</script>\n"
        "</body>\n"
        "</html>"
    )


@router.get("", response_class=HTMLResponse)
async def workbench_page(request: Request) -> HTMLResponse:
    """Render the interactive Compliance Triage Workbench UI."""
    svc = _get_service(request)
    cases = await svc.list_cases()
    return HTMLResponse(content=_render_workbench_html(cases))


@router.get("/cases")
async def list_workbench_cases(request: Request) -> list[dict[str, Any]]:
    """Return masked compliance triage cases in JSON."""
    svc = _get_service(request)
    return await svc.list_cases()


@router.post("/cases/{case_id}/decide")
async def submit_workbench_decision(
    case_id: str,
    decision: HumanDecision,
    request: Request,
) -> dict[str, Any]:
    """Resume a paused LangGraph HITL case and seal its SHA-256 audit hash."""
    svc = _get_service(request)
    return await svc.submit_hitl_decision(case_id, decision)
