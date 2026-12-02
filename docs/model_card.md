# Model Card: TriageLedger Fraud & AML Alert Scorer *(Template — Populate Metrics in Phase 3)*

## 1. Model Details
- **Model Name:** `TriageLedger-RiskScorer-v1` (Calibrated `LightGBM` + `IsolationForest` ensemble)
- **Task:** Real-time binary risk scoring & compliance alert queue prioritization for simulated payment transfers.
- **Explainability:** Exact `TreeSHAP` feature contributions mapped deterministically to standardized compliance reason codes (e.g., `RC_MULE_RAPID_PASSTHROUGH`, `RC_ATO_NEW_DEVICE_SPIKE`, `RC_STRUCTURING_SUB_THRESHOLD`).
- **Inference SLA Target:** `<50ms` (`p95`) with zero LLM calls in the transaction hot path.

## 2. Intended Use & Regulatory Positioning
- **Intended Use:** Prioritize suspicious payment alerts for human compliance analyst triage (`compliance_alerts` queue).
- **Out-of-Scope / Prohibited Use:**
  - **Creditworthiness / Loan Scoring Excluded:** Under **EU AI Act (Regulation (EU) 2024/1689) Annex III Point 5(b)**, AI systems evaluating natural persons' creditworthiness are High-Risk, whereas *"AI systems used for the purpose of detecting financial fraud"* are explicitly carved out. TriageLedger prohibits "dual-use" coupling of fraud scores into lending or credit-limit decisions.
  - **No Autonomous Account Closure:** Escalated alerts require **Human-in-the-Loop** disposition (`LangGraph interrupt()`).

## 3. Training & Evaluation Data (Anti-Circularity Design)
- **Source:** 100% deterministic, zero-PII synthetic multi-agent economy (`NumPy` + `Faker`), containing:
  - Normal consumer/business flows (salaries, utilities, retail, P2P).
  - **Confounding Benign Twins:** Legitimate high-velocity payroll batching and marketplace disbursements designed to defeat naive rule thresholds.
  - **Temporal Drift & Label Maturation Gap:** Chronological `Train -> Calibration -> Out-of-Time Test` split separated by an embargo buffer simulating delayed chargeback/SAR confirmation.
  - **Holdout Unseen Typology:** One fraud/AML typology is excluded from supervised `LightGBM` training to measure zero-day generalization honestly.
- **Point-in-Time Guarantee:** All rolling velocity (`1h`, `24h`, `7d`) and graph (`fan-in`, `fan-out`, `dwell_time`) features are computed strictly over `tx_ts' < tx_ts`.

## 4. Measured Performance *(To Be Populated in Phase 3 via `make eval-ml`)*
| Model | PR-AUC | Recall @ FPR <= 0.5% | Precision @ Daily Alert Budget (`K=50`) | Brier Score (Calibration) | Holdout Unseen Typology Recall | `p95` Latency |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Static Rule Baseline | `X_rule` | `Y_rule%` | `W_rule%` | `N/A` | `H_rule%` | `P_rule ms` |
| Isolation Forest | `X_iso` | `Y_iso%` | `W_iso%` | `N/A` | `H_iso%` | `P_iso ms` |
| Calibrated LightGBM | `X_lgbm` | `Y_lgbm%` | `W_lgbm%` | `B_lgbm` | `H_lgbm%` | `P_lgbm ms` |

## 5. Limitations & Ethical Considerations
- Synthetic distributions cannot capture full adversarial adaptation or real banking network topology; reported numbers validate pipeline correctness and relative baseline gains, not real-world loss rates.
- Subgroup stability slices (e.g., new accounts vs. tenured accounts, low-amount vs. high-amount cohorts) will be logged alongside calibration curves in Phase 3.
