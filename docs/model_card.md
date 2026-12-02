# Model Card: TriageLedger Fraud & AML Alert Scorer

## 1. Model Details
- **Model Name:** `TriageLedger-RiskScorer-v1` (Platt-Calibrated `LightGBM` + `IsolationForest` ensemble)
- **Task:** Real-time binary risk scoring & 3-band compliance alert queue routing (`AUTO_APPROVE`, `STEP_UP_SCA`, `HOLD_FOR_TRIAGE`) for payment transfers.
- **Explainability:** Exact `TreeSHAP` feature contributions mapped deterministically to standardized compliance reason codes (`RC_01_RAPID_MULE_PASSTHROUGH`, `RC_02_SHARED_DEVICE_RING`, `RC_03_CARD_TESTING_PROBES`, `RC_04_SUB_THRESHOLD_STRUCTURING`, `RC_05_DORMANT_ACCOUNT_WAKEUP`, etc.).
- **Measured Single-Row Inference Latency (`p95`):** `0.801 ms` (well within the `<50 ms` hot-path SLA, with zero LLM calls).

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

## 4. Measured Performance (`seed=42`, `55,000` tx / `14,983` OOT Test Rows, `231` Positives)
Reproduced via `python -m triageledger.risk.cli --seed 42 --output evals/results/ml_benchmark.json`:

| Model | PR-AUC | Recall @ FPR <= 0.5% | Precision@50 / Recall@50 (`K=50/day`) | Brier / ECE | Holdout Unseen Typology Recall (`@hold` / `@0.5% FPR`) | Benign Twin FPR (`@hold`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Static Rule Baseline | `0.8557` | `81.82%` | `18.48%` / `100.00%` | `0.008152` / `0.015886` | `5.26%` / `100.00%` | `0.00%` |
| Isolation Forest (Unsupervised) | `0.3785` | `0.87%` | `18.00%` / `97.40%` | `0.023674` / `0.083930` | `92.98%` / `0.00%` | `40.88%` |
| LightGBM (Raw) | `0.9256` | `92.64%` | `18.00%` / `97.40%` | `0.009764` / `0.010695` | `14.04%` / `77.19%` | `0.00%` |
| **Platt-Calibrated LightGBM + Anomaly Ensemble** | **`0.9439`** | **`93.07%`** | **`18.24%` / `98.70%`** | **`0.003447` / `0.002144`** | **`47.37%` / `78.95%`** | **`0.55%`** |

### Operational Routing, Drift & Subgroup Slices (`evals/results/ml_benchmark.json`)
- **Cost-Sensitive Thresholds:** `sca_threshold = 0.075`, `hold_threshold = 0.15` (`14,756` Auto-Approve, `18` Step-Up SCA, `209` Hold for Triage across `25` OOT test days).
- **Score PSI Drift (Val vs OOT Test):** `0.00489` (`< 0.10` stability threshold).
- **Subgroup Stability Slices (`PR-AUC`):** New Beneficiary `0.9589` vs Repeat Beneficiary `0.9010`; High Ticket (`>= EUR 2,000`) `0.9467` vs Low Ticket `0.9435`.

## 5. Limitations & Ethical Considerations
- Synthetic distributions cannot capture full adversarial adaptation or real banking network topology; reported numbers validate pipeline correctness and relative baseline gains, not real-world loss rates.
- Holdout unseen typology recall (`47.37%` at calibrated hold threshold, `78.95%` at `0.5%` FPR) reflects the genuine difficulty of zero-day detection compared to known supervised typologies (`93.07%` overall recall at `0.5%` FPR).
