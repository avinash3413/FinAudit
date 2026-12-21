# FinAudit — Neuro-Symbolic GST Audit & DRC-01C Defense Workbench

**Live Deployment (Cloud Run, `asia-south1`):** [https://finaudit-75993324243.asia-south1.run.app](https://finaudit-75993324243.asia-south1.run.app)

FinAudit combines **Gemini 4 multimodal perception, calibrated policy gating, and grounded legal reasoning** with **deterministic Python verification** for Indian GST compliance and Form GST DRC-01C defense. Form GST DRC-01C (Rule 88D) is issued for **GSTR-3B vs GSTR-2B ITC mismatches**; this workbench uses the Purchase Register as the claimed-ITC proxy against GSTR-2B.

| Invoice Audit & Forensics | GSTR-2B Reconciliation & DRC-01C Defense |
| :---: | :---: |
| ![Invoice Audit & Forensics](docs/screenshots/01_invoice_audit_bboxes.png)<br/>*Tier 0 RS256 QR (`0 tok`) + `gemini-helium` red bounding boxes catching Mod-36 `'T'` & `+₹150` math traps* | ![GSTR-2B Reconciliation & DRC-01C Defense](docs/screenshots/02_gstr2b_drc01c_defense.png)<br/>*`₹2,06,999.25` (`+121.48%`) DRC-01C defense streamed by `gemini-4-neon` with `<PAN_1>` / `<EMAIL_1>` DPDP masking* |
| **Zero-Token Policy Guardrail** | **Pre-Approval Blast Radius & Policy v1.1** |
| ![Zero-Token Policy Guardrail](docs/screenshots/03_policy_guardrail_block.png)<br/>*`gemini-decision-2` (`0` output tokens, `<1s`) blocks non-binding rumours & short-circuits `gemini-4-neon`* | ![Pre-Approval Blast Radius & Policy v1.1](docs/screenshots/04_policy_v1_1_blast_radius.png)<br/>*Deterministic blast-radius preview (`+₹12,000` ITC on HSN `392690`), SHA-256 `v1.1` commit & 1-click rollback* |

## Architecture (4-Layer Neuro-Symbolic Stack)

```mermaid
flowchart TD
  IN["Invoice Intake (PNG / JPG / WEBP / PDF)"] --> T0["Layer 1: Tier 0 Crypto Fast-Path (OpenCV QR + PyJWT RS256, 0 LLM Tokens)"]
  T0 -->|"Valid Signed IRP QR"| PY["Layer 3: Deterministic Python Compliance Engine (Mod-36 GSTIN, Decimal Math, GST 2.0, RCM Rule 47A, 4-Bucket PR vs GSTR-2B)"]
  T0 -->|"No QR / Unsigned / Tampered"| T2["Layer 2: Multimodal Perception (gemini-helium, verbatim JSON + 0..1000 bounding boxes)"]
  T2 --> PY
  PY -->|"Verdicts, Checksums, Exposure"| UI["Workbench UI + CA Audit Pack (.zip) + SHA-256 Policy Ledger"]
  PY -->|"BLOCK / WARN_BLOCK / DRC-01C"| DPDP["DPDP PII Shield (masks extracted PII before outbound Agent calls)"]
  DPDP --> T4A["Layer 4A: Autonomous Investigation Agent (gemini-4-neon + Python Tools + Google Search, SSE)"]
  T4A -->|"Local Re-Hydration"| UI
  CIRC["CBIC Circulars / Live Web Discovery / Custom Paste"] --> T4B["Layer 4B: HITL Policy Gatekeeper (gemini-decision-2 Decisions API, 0 output tokens)"]
  T4B -->|"Calibrated Gate Pass"| PARSE["Structured 5-Lever Diff (gemini-4-neon) + Blast-Radius Dry Run"]
  PARSE -->|"Partner CA Sign-Off (RBAC)"| PY
```

### Why 4 Layers?
- **`Tier 0` Crypto (`OpenCV` + `PyJWT` RS256 + `QRCodeDetectorAruco` fallback):** Instantly verifies signed e-Invoice QR codes on images and PDFs with zero LLM tokens against the **local demo RSA-2048 IRP keypair** (production swaps in the official NIC-IRP public key), and classifies UPI/external/tampered QRs forensically.
- **`gemini-helium`:** Stateless multimodal vision extractor (`store=False`) returning verbatim JSON fields and `0..1000` bounding boxes (never allowed to auto-correct typos or GSTIN check digits), with `429/5xx` exponential backoff retry.
- **Deterministic Python Engine:** Executes every tax calculation using `Decimal` arithmetic — Luhn Mod-36 GSTIN checksum validation, single- & multi-slab CGST/SGST/IGST checks, bitemporal GST 2.0 slab rules (cutoff `2025-09-22` + HSN overrides), RCM Rule 47A 30-day self-invoice clock, and 4-bucket PR vs GSTR-2B matching.
- **`gemini-decision-2` & `gemini-4-neon`:** `gemini-decision-2` gates regulatory circulars via calibrated probabilities (`0` output tokens) before human review; `gemini-4-neon` streams tool-verified DRC-01C replies, vendor discrepancy emails, and RCM compliance packs grounded with Google Search.

## Key Capabilities

### 3-Tab Audit Workbench
1. **Invoice Audit:** Queue of 6 curated sample invoices plus custom PNG/JPG/WEBP/PDF uploads. Interactive bounding-box overlay linked to deterministic check cards, non-persisted bitemporal date preview (`2025-09-15` vs `2026-11-10`), and streaming Resolution Agent drafts.
2. **GSTR-2B Reconciliation:** 4-bucket Purchase Register vs GSTR-2B matcher (`Exact`, `Normalized`, `Missing in 2B`, `Compliance / Sec 17(5)`) with RCM Table 4(A)(3) exclusion, custom CSV/JSON upload persistence, Tab 1 invoice sync (`Quarantined from PR` for `BLOCK` documents), Reset to Sample Dataset, and live Form GST DRC-01C Part B drafting. Custom GSTR-2B uploads accept both the simplified FinAudit JSON and the official GSTN portal schema (`data.docdata.b2b` with `ctin` / `inv` / `inum` / `idt`). Rule 88D / DRC-01C tracks GSTR-3B vs GSTR-2B ITC mismatches; missed RCM Rule 47A clocks are a separate Tab 1 finding. Uploaded PDFs are rasterized to a page-1 PNG preview so the 2D bounding-box overlay stays available.
3. **Policy Gate (HITL):** Ingest official CBIC Central Tax notifications (`Notification No. 38/2023-Central Tax` introducing Rule 88D / Form GST DRC-01C, `Notification No. 10/2023-Central Tax` setting the ₹5 crore e-invoicing threshold, and `Notification No. 13/2020-Central Tax` for Rule 48(4) e-invoicing), synthetic demo notification fixtures (`DEMO-01/2026-CT(Rate)`, `DEMO-02/2026-CT(Rate)`, `DEMO-03`), live CBIC web discoveries (`Scan Live`), or pasted notification text. `gemini-decision-2` blocks non-binding rumours or undated drafts; approved proposals create SHA-256 hash-chained immutable policy versions (`v1.0 → v1.1`) with pre-approval rupee blast-radius simulation and 1-click rollback. When demo invoices have not been audited yet, blast-radius evaluation falls back to `demo_data/ground_truth.json` and the UI labels that run as **Baseline demo fixture** (or **Mixed: live audits + baseline demo fixture**).

### Enterprise Trust & Governance
- **DPDP PII Shield:** During **Investigation Agent** runs (`gemini-4-neon`) and manual policy-text pasting, extracted PAN, sole-proprietor GSTIN PAN segments, phone numbers, emails, UPI VPAs, and bank account / IFSC fields are masked in server memory before leaving the host and re-hydrated locally in the streamed deliverable. Every trace includes an expandable *Inspect Redacted Payload* proof. *(Stateless Tier 2 `gemini-helium` OCR passes `store=False` to opt out of server-side interaction retention while inspecting raw invoice pixels to read fields and checksums verbatim.)*
- **Maker-Checker RBAC Simulation:** Header role switcher (`Junior Associate` vs `Partner CA`, enforced server-side via `X-FinAudit-Role`). Junior Associates can audit and stage circulars, while approving, rejecting, or rolling back policy versions requires `partner_ca` (`HTTP 403` otherwise).
- **One-Click CA Audit Pack (`.zip`):** Pure-Python export containing a print-ready `audit_report.html` certificate, `deliverable.md`, and machine-readable `verification_certificate.json` with `record_sha256`, `policy_sha256`, and `prev_policy_sha256` chain validation. If an AI draft was generated under a different policy version (e.g. after rolling back `v1.1 → v1.0`), the pack flags `deliverable_stale: true` and `has_current_ai_deliverable: false` and renders a prominent `STALE POLICY WARNING` banner in both Markdown and HTML outputs.

### Security Model
- **Simulated Maker-Checker Roles (Demo Only):** The `X-FinAudit-Role` header and header role switcher (`Junior Associate` / `Partner CA`) are a **demo stand-in** for server-verified SSO / Identity-Aware Proxy (IAP) identity assertions, not real authentication. In production, replace client-supplied role headers with verified SSO/IAP claims (for example, Cloud IAP JWT headers or OIDC group assertions).
- **Live Web Scan Hardening:** `Scan Live` resolves Google grounding redirect URLs (`vertexaisearch.cloud.google.com` only; max 3 hops, 5 s total, headers only, no cookies, never fetches any non-Google host) and filters final destinations against `CBIC_ALLOWED_DOMAINS` (`cbic.gov.in`, `cbic-gst.gov.in`, configurable via `FINAUDIT_CBIC_ALLOWED_DOMAINS`) using strict hostname matching. Allowed citations display the **`CBIC-domain citation`** provenance badge alongside `"AI-summarised web content — verify against the source link before approving."` Proposals with `NO_RELEVANT_SOURCE` or no allowlisted citation are blocked before invoking the parser, and regulatory text is wrapped inside explicit untrusted-data delimiters when calling `gemini-4-neon`.
- **Session Isolation (Opt-In for Public Demos):** When `FINAUDIT_SESSION_ISOLATION=1` is enabled (such as on Cloud Run), each browser receives an `HttpOnly`, `SameSite=Lax` `finaudit_sid` cookie backed by an isolated SQLite file under `data/sessions/<sid>.db` with strict hex validation and best-effort 6-hour stale DB cleanup.

## Local Setup & Run

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Edit .env and set GEMINI_API_KEY
```

Start locally:

```bash
.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8080 --reload
```

### Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `GEMINI_API_KEY` | *(required for live Tier 2, Agent & Gate)* | Gemini API key |
| `GEMINI_EXTRACTION_MODEL` | `gemini-helium` | Multimodal invoice extraction model |
| `GEMINI_EXTRACTION_THINKING_LEVEL` | `minimal` | Extraction thinking level |
| `GEMINI_AGENT_MODEL` | `gemini-4-neon` | Investigation & legal drafting model |
| `GEMINI_AGENT_THINKING_LEVEL` | `low` | Agent thinking level |
| `GEMINI_DECISION_MODEL` | `gemini-decision-2` | Tab 3 policy gatekeeper model (`v1beta` Decisions API) |
| `FINAUDIT_DB_PATH` | `./finaudit.db` (`/app/data/finaudit.db` in Docker) | SQLite database path |
| `FINAUDIT_EVAL_DATE` | `2026-12-18` | Default statutory reference date |
| `FINAUDIT_SESSION_ISOLATION` | `0` (off) | Set to `1` to isolate each browser session in its own SQLite DB (`data/sessions/<sid>.db`) via `HttpOnly` `finaudit_sid` cookie (with 6h stale DB cleanup) |
| `FINAUDIT_DEMO_MODE` | `0` (off) | Set to `1` to enable `POST /api/demo/reset` and the header `Reset demo` button (resets only the current session to baseline `v1.0`) |

## Verification & Testing

```bash
# Full unit & API test suite (offline-safe)
.venv/bin/python -m pytest

# Deterministic + Tier-0 QR + Reconciliation canary
.venv/bin/python eval_canary.py --deterministic-only

# Full live canary against Gemini 4 (requires GEMINI_API_KEY)
.venv/bin/python eval_canary.py
```

### Verification & Canary Benchmarks

| Benchmark / Suite | Scope | Verified Result |
| --- | --- | --- |
| **Deterministic Canary (`eval_canary.py --deterministic-only`)** | 6 curated sample invoices + bitemporal GST 2.0 (`2025-09-15` vs `2026-11-10`) + reconciliation | **6/6 PASS** (`100%` decision, router-tier & compliance-code parity) |
| **Tier 0 Crypto Fast-Path (`01_einvoice_valid_qr.png`)** | OpenCV multi-pass QR decode + PyJWT RS256 against the local demo RSA-2048 IRP keypair | **`43 ms`** backend / **`74 ms`** UI click · **`0` LLM tokens** · `₹36,000` IGST verified locally |
| **PR vs GSTR-2B Reconciliation** | 12 Purchase Register rows vs 11 GSTR-2B rows (`B1=4`, `B2=3`, `B3=3`, `B4=4`, `RCM Excl=1`) | Gap **`₹2,06,999.25`** (**`+121.48%`**) · Rule 88D / DRC-01C GSTR-3B vs GSTR-2B ITC mismatch · `₹20,040` Sec 17(5) isolated |
| **Policy Gate Short-Circuit (`gemini-decision-2`)** | Non-binding / undated draft (`v1beta` Decisions API) | **`276 ms`** API / **`≤ 683 ms`** UI (`291` Decision-2 tok, **`0`** Neon parse tok) |
| **Unit, API, Policy & Security Suite (`pytest`)** | Deterministic math/GSTIN, FastAPI routes, HITL policy lifecycle, PDF PNG preview, official CBIC fixtures, GSTN GSTR-2B JSON, RBAC, DPDP, adversarial injection, and statutory edge cases | See Verification Scorecard below |

### Verification Scorecard

Reproduce offline (no Gemini network calls required):

```bash
.venv/bin/python -m pytest
```

| Scorecard item | Evidence | Result |
| --- | --- | --- |
| Full offline suite | `.venv/bin/python -m pytest` | **89 passed** |
| Demo trap recall | Curated invoices `03`/`04`/`05`/`06` still BLOCK or WARN_BLOCK with ground-truth codes | **4/4 recalled** |
| Clean-invoice false positives | Genuine GST invoices across 0/5/12/18/40% slabs and states `07/24/27/29/33` | **0 false flags** |
| Prompt-injection resistance | Injection text in invoice fields cannot override Mod-36 GSTIN, Decimal math, DPDP masking, or the calibrated policy gate | **held** |
| Statutory edge cases | Mod-36 GSTIN, GST 2.0 cutoff `2025-09-22`, Rule 47A 30-day RCM clock, Rule 88D DRC-01C (>20% or >₹25 lakh GSTR-3B/PR vs GSTR-2B ITC) | **covered** |
| PDF preview + bbox overlay | Uploaded PDFs render page 1 to PNG; Tab 1 uses `<img>` + 2D overlay, with a link to the original PDF | **covered** |
| Official CBIC + GSTN schema | Real CBIC notifications `38/2023-CT`, `10/2023-CT`, `13/2020-CT`; official GSTN `data.docdata.b2b` GSTR-2B JSON | **covered** |

### Reproducing Sample Demo Data

All bundled demo assets under `demo_data/` (6 synthetic B2B invoice PNGs including the skewed phone-photo scan and authentic US Delaware SaaS bill, `purchase_register.csv`, `gstr2b.json`, `ground_truth.json`, and the local demo RSA-2048 IRP keypair) are deterministically generated via [`generate_demo_data.py`](generate_demo_data.py). Production deployments swap in the official NIC-IRP public key:

```bash
# Regenerate the entire synthetic demo dataset
.venv/bin/python generate_demo_data.py

# Or regenerate only the authentic US Delaware SaaS invoice (06_rcm_foreign_saas.png)
.venv/bin/python generate_demo_data.py --only-invoice-06
```

## Deploy to Cloud Run (`asia-south1`)

Secrets (`.env` and `demo_data/keys/irp_private_key.pem`) are excluded by `.gcloudignore` and scrubbed inside the `Dockerfile`.

First-time deploy (prefer Secret Manager for `GEMINI_API_KEY`):

```bash
gcloud run deploy finaudit \
  --source . \
  --region asia-south1 \
  --max-instances 1 \
  --allow-unauthenticated \
  --update-env-vars GEMINI_EXTRACTION_MODEL=gemini-helium,GEMINI_AGENT_MODEL=gemini-4-neon,GEMINI_DECISION_MODEL=gemini-decision-2,FINAUDIT_SESSION_ISOLATION=1,FINAUDIT_DEMO_MODE=1 \
  --update-secrets GEMINI_API_KEY=GEMINI_API_KEY:latest
```

Subsequent clean redeploys (preserving `GEMINI_API_KEY` secret binding):

```bash
gcloud run deploy finaudit --source . --region asia-south1 --max-instances 1 --allow-unauthenticated --update-env-vars FINAUDIT_SESSION_ISOLATION=1,FINAUDIT_DEMO_MODE=1 --quiet
```

Smoke check:

```bash
curl -sSf https://finaudit-75993324243.asia-south1.run.app/health
curl -sSf https://finaudit-75993324243.asia-south1.run.app/api/policy/state
```

## License

MIT License — see [LICENSE](LICENSE).
