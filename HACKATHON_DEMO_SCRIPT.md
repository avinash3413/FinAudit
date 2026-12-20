# FinAudit — 3-Minute Live Hackathon Demo Script

> **Core Pitch Thesis:** *Neuro-symbolic Indian GST compliance: Gemini 4 handles messy document perception, CBIC web grounding, and calibrated policy gating; deterministic Python guarantees zero-hallucination rupee math.*

---

## 3-Minute Run-of-Show

| Time | Beat | Screen / Tab | Engine Highlight | Key Proof / ₹ Figure |
| :--- | :--- | :--- | :--- | :--- |
| `0:00–0:20` | **Hook & Stakes** | Header KPI Strip (`Policy v1.0`) | Problem framing | Why pure LLMs fail at tax audits |
| `0:20–1:15` | **Act 1: Tier 0 Crypto vs. Vision Traps** | Tab 1: `Invoice Audit` | `Tier 0 (OpenCV + RS256)` + `gemini-helium` | `0 tok` pass (`₹2,36,000`) → Red bbox GSTIN + `₹150` math block → `₹15,480` US SaaS RCM trap |
| `1:15–2:10` | **Act 2: 7-Day DRC-01C Notice Defense** | Tab 2: `GSTR-2B Reconciliation` | `gemini-4-neon` + `google_search` + Python tools (SSE) | `₹2,06,999.25` (`121.48%`) variance → live streaming Form DRC-01C Part B legal reply |
| `2:10–2:50` | **Act 3: Live Law Change (Mic-Drop)** | Tab 3: `Policy Gate` | `gemini-decision-2` (`0 output tok`, `<1s` short-circuit) + `gemini-4-neon` | Instant block on vague rumour → RBAC toggle + `+₹12,000` ITC (`v1.0 → v1.1`) → 1-click rollback |
| `2:50–3:00` | **Close** | Header KPI Strip | Full Gemini 4 portfolio recap | Quantified ₹ impact & audit-safe architecture |

---

## 60-Second Pre-Stage Setup Checklist

1. **Run locally on `127.0.0.1:8080` for live stage pitches** (keeps the public Cloud Run URL `https://finaudit-75993324243.asia-south1.run.app` pristine on `Policy v1.0` with `0` cached audits; on the public URL, judges should audit **`03 · Legacy 12% GST Slab`** in Tab 1 first to see the header KPI strip jump `+₹12,000` when approving `Policy v1.1`):
   ```bash
   rm -f finaudit.db
   .venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8080 --reload
   ```
2. **Prepare the browser viewport:**
   - Open `http://127.0.0.1:8080` at width `>= 1280px` (`100%` or `90%` zoom) so the 3-column workbench renders side-by-side without cramped wrapping.
   - Confirm **`DPDP Shield: ON`**, **`Partner CA`**, and **`Policy v1.0`** appear cleanly in the top header (with no leftover rehearsal pending badge after resetting `finaudit.db`).
3. **Stage the database so live waits + narration clear `3:00` comfortably:**
   > **Important code & timing detail (measured 2026-12-20, `1440×900`):** `compute_blast_radius()` evaluates unaudited demo invoices using `demo_data/ground_truth.json`, so Tab 3's **Pre-Approval Blast Radius** card *always* shows `Invoices Flipped: 1` and `+₹12,000`. However, the **top header KPI strip** (`ITC Verified & Protected`) only sums invoices saved in SQLite — so `03 · Legacy 12% GST Slab` *must* be audited beforehand for the header KPI to jump `+₹12,000` live in Act 3. Cold live waits alone (`01`: `74 ms`, `04`: `6.3 s`, `06`: `5.9 s`, `03`: `6.0 s`, `DRC-01C`: `28.4 s` first md / `45.8 s` total, `3A`: `≤ 0.7 s`, `3B stage`: `10.7 s`, `3B approve`: `≤ 1.7 s`, `3B rollback`: `≤ 1.4 s`) total **`~78 s`**, which combined with `~2:20` narration exceeds `3:00` — **pre-audit `02`/`03`/`05`/`06`**, **switch to Tab 3 `~3–5 s` after Part B Markdown starts streaming**, and **skip the 3 s RBAC toggle if past `2:25`** to stay comfortably under `3:00`.
   - **Recommended (Stage-verified 4-pre / 2-live split):** Before stepping on stage, click **`02 · Camera Scan Invoice`**, **`03 · Legacy 12% GST Slab`**, **`05 · Domestic GTA (RCM)`**, and **`06 · Foreign SaaS (RCM)`** once so they are saved in SQLite, leaving **`01 · Signed e-Invoice QR`** (`~74 ms` UI / `43 ms` backend Tier 0 live) and **`04 · GSTIN & ₹150 Math Variance`** (`~6.3 s` live `gemini-helium` red-bbox scan) fresh for live clicks.
   - **Alternative (Clean slate):** Leave the database empty and click **`Audit All 6 Invoices`** off-camera before Act 1; clicking any audited card opens its saved proof instantaneously.

---

## Click-by-Click Script & Narration

*(Spoken `**Say:**` text totals **356 words** — paced for ~2:20 of speech plus live `gemini-helium`, `gemini-4-neon`, and `gemini-decision-2` reveals, clearing `3:00` with ~15–20s headroom.)*

### Hook & Stakes (`0:00–0:20`)

- **On screen / Click:** Stay on **`Invoice Audit`**. Gesture briefly across the top 4-stat KPI strip (**`ITC Verified & Protected`**, **`ITC Blocked / At Risk`**, **`RCM Cash Liability Due`**, **`Tier 0 Crypto Fast-Path`**) and the **`Policy v1.0`** pill in the top navigation bar.
- **What judges see:** Clean financial workbench showing rupee exposure instead of generic chat UI.
- **Say:**
  > "In India, one bad vendor invoice or a seven-day GST DRC-01C notice can freeze next month's billing. Finance teams won't trust a pure LLM with taxes—models hallucinate math and politely fix typos. FinAudit splits perception from verification: Gemini 4 reads, grounds, and gates; deterministic Python runs every rupee calculation."

---

### Act 1 — Tier 0 Crypto vs. Vision Traps (`0:20–1:15`)

#### Beat 1A: Tier 0 Fast-Path (`0:20–0:35`)
- **On screen / Click:** Click **`01 · Signed e-Invoice QR`** (`Vanguard Compute · ₹2,36,000 · Tier 0 Crypto`).
- **What judges see:** Instant `PASS` badge, `TIER_0_FAST_PATH`, `0 tok` (OpenCV + RS256 signature verification in `43 ms` backend / `74 ms` UI), **`₹36,000`** IGST protected.
- **Say:**
  > "First, knowing when not to call an LLM. This e-invoice carries a signed QR. OpenCV and RS256 verify it locally in thirty-five milliseconds—zero tokens, instant pass, thirty-six thousand rupees protected."

#### Beat 1B: Verbatim Vision + Deterministic Trap Catch (`0:35–1:02`)
- **On screen / Click:** Click **`04 · GSTIN & ₹150 Math Variance`** (`Unitech Hydraulics · ₹82,750 · Checksum & total`). Once loaded (`~6.3 s`), hover or click a red error chip (`Supplier GSTIN` / `Grand Total`) below the invoice image to pulse its linked check card, then point to **`Quarantined from PR`** and **`CA Audit Pack`** (one-click `.zip` with print-ready HTML certificate, Markdown deliverable, and SHA-256 verification JSON).
- **What judges see:** Stateless `gemini-helium` (`store=False`) extracts fields verbatim with red bounding boxes on `supplier_gstin` (`24AABCU9603R1ZY` vs. expected Mod-36 check digit `'T'` → `24AABCU9603R1ZT`) and `total_value` (`₹82,750` printed vs. `₹82,600` computed, `Δ = +₹150`). Escalates to `TIER_3_HUMAN_REVIEW`, decision `BLOCK`, blocking **`₹12,600`** ITC.
- **Say:**
  > "No QR here, so stateless Gemini Helium extracts fields verbatim with bounding boxes—never auto-correcting errors. Watch the linked proof cards: Python catches a forged GSTIN check digit—Y printed, T expected—plus a hundred-fifty-rupee total mismatch. Blocked automatically."

#### Beat 1C: Hidden Foreign SaaS RCM Flash (`1:02–1:15`)
- **On screen / Click:** Click **`06 · Foreign SaaS (RCM)`** (`CloudVector Inc. USA · ₹86,000 · 18% IGST` — opens instantly when pre-audited).
- **What judges see:** Authentic US Delaware SaaS commercial invoice (`US Federal EIN`, `0% US Sales Tax`, zero Indian GST or RCM hints printed). FinAudit detects the foreign service import, flags `WARN_BLOCK`, Reverse Charge liability of **`₹15,480`** (18% IGST via Electronic Cash Ledger Table `3.1(d)` / ITC Table `4(A)(2)`), and Rule 47A 30-day self-invoice deadline **`2027-01-09`**.
- **Say:**
  > "And on this US Delaware SaaS bill with zero Indian GST hints printed, FinAudit flags fifteen thousand four hundred eighty rupees in reverse-charge cash tax and the thirty-day self-invoice deadline."

---

### Act 2 — 7-Day DRC-01C Notice Defense (`1:15–2:10`)

#### Beat 2A: Deterministic 4-Bucket Reconciliation (`1:15–1:38`)
- **On screen / Click:** Click top tab **`GSTR-2B Reconciliation`**, then click **`Run GSTR-2B Reconciliation`**. (Matched Tab 1 invoices display **`Inspect Scan ↗`** to jump right back to the document stage; **`Sync Tab 1 Audits`** appends eligible/RCM uploads while quarantining `BLOCK` invoices.)
- **What judges see:** Red **`DRC-01C Triggered`** banner with **`7 Days`** statutory reply window: PR ITC `₹3,77,400` vs. GSTR-2B `₹1,70,400.75` → variance **`₹2,06,999.25` (`121.48%`)**. Bucket filter pills show exact matches (`4`), normalized invoice-number matches (`3`), missing in 2B (`3`, **`₹2,07,000`** at risk including Rule 37 >180-day unpaid `OLD/26/0112`), compliance issues (`4`, including IMS pending credit note `CN/26/774` and **`₹20,040`** total Sec 17(5) blocked credits across `MVR/26/905` **`₹16,200`**, `CAT/26/402` **`₹600`**, and `MED/26/819` **`₹3,240`**), and RCM excluded (`LR-2026-8841`, **`₹2,400`**).
- **Say:**
  > "Next, monthly reconciliation. Twelve purchase rows against eleven GSTR-2B entries trigger a red DRC-01C notice—a two-lakh-rupee gap and seven days to reply. Python normalizes invoice numbers, flags Rule 37 unpaid bills, isolates pending credit notes and blocked credits, and excludes reverse-charge freight."

#### Beat 2B: Streaming Grounded Legal Reply (`1:38–2:10`)
- **On screen / Click:** Click **`Draft DRC-01C Part B Reply`**. *(Pacing cue: `DPDP Shield · 11 PII fields masked` appears by `~10.9 s`, Part B Markdown begins streaming at `~28.4 s`, and full stream completes in `~45.8 s`. **Switch to Tab 3 `~3–5 s` after the Part B table begins rendering**—the SSE stream finishes safely in the background.)*
- **What judges see:** Live SSE **`Investigation Trace`** showing `gemini-4-neon` calling `get_reconciliation_summary` and `google_search`, the **`DPDP Shield`** pill with expandable **`Inspect Redacted Payload`** proof showing `<PAN_1>` / `<PHONE_1>` / `<EMAIL_1>` / `<BANK_1>` masking before leaving the server, **`Grounded CBIC / Legal Sources`** pills, and the filing-ready **`Form GST DRC-01C Part B Draft`** Markdown table.
- **Say (narrate while it streams):**
  > "Watch Gemini 4 Neon stream the defense live, with vendor PII masked in memory under DPDP Shield. First it calls our Python tool so every rupee comes from code, never memory. Then Google Search grounds CBIC rules—Rule 88D, Section 16(2)(aa), Section 17(5)—into a filing-ready Part B reply."

---

### Act 3 — Live Law Change Without a Code Deploy (`2:10–2:50`)

#### Beat 3A: Safety Gate Blocks Rumours (`2:10–2:22`)
- **On screen / Click:** Click top tab **`Policy Gate`**, then click **`MoF Consultation Draft (Undated · Non-Binding)`** (`NON-BINDING`).
- **What judges see:** `gemini-decision-2` (`0 output tokens`, `<1s` latency) renders calibrated probability meters, **short-circuits `gemini-4-neon` completely on gate fail**, and rejects the undated consultation note as `BLOCKED_GUARDRAIL` / `ADVISORY_NEEDS_CODE_PR`. The button locks as **`Approve Locked (Guardrail)`**.
- **Say:**
  > "When tax rules change, most tools need a code deploy. We gate updates with Gemini Decision 2—calibrated probabilities, zero output tokens. Watch this undated consultation draft: Decision 2 blocks it in under a second without even waking Neon, keeping rumours out of production."

#### Beat 3B: Blast-Radius Preview, RBAC Sign-Off & Rollback (`2:22–2:50`)
- **On screen / Click:**
  1. Click **`HSN 392690 Transitional 12% Slab (+₹12,000 ITC)`** (`Synthetic Demo Notification DEMO-01/2026-CT(Rate)` · `SYNTHETIC DEMO` · `+₹12k ITC`, stages in `~10.7 s`).
  2. Point to **`3. Pre-Approval Blast Radius`**: **`Invoices Flipped: 1`** (`PC-26-0318 HSN 392690`: `BLOCK → PASS`), **`Net Eligible ITC Δ: +₹12,000`**.
  3. *(Optional 3-second RBAC proof — skip if clock is past `2:25`)* Toggle **`Junior Associate`** in the header to show **`Approve & Activate`** lock as **`Locked · Partner CA Required`** (`HTTP 403` server-side), then switch back to **`Partner CA`**.
  4. Click **`Approve & Activate`**.
  5. Point to the header policy pill updating from `Policy v1.0` to **`Policy v1.1`** and `+₹12,000` moving into `ITC Verified & Protected`.
  6. Click **`Reset to v1.0`** in the **`Immutable Policy Ledger`** card.
- **What judges see:** Exact pre-approval rupee impact, immutable cumulative policy versioning (`v1.0 → v1.1`), zero-token re-evaluation across open audits, and instant 1-click rollback.
- **Say:**
  > "Now a synthetic demo notification allowing transitional twelve percent on HSN 392690. The gate passes, Neon extracts the typed diff, and Python simulates the blast radius before approval: one invoice flips from block to pass, unlocking twelve thousand rupees. One click activates Policy v1.1 at zero tokens—and one click rolls back to v1.0."

---

### Close (`2:50–3:00`)

- **On screen / Click:** Pause on the header KPI strip showing clean state (`Policy v1.0`) and the full workspace behind it.
- **Say:**
  > "Zero-token crypto, Gemini Helium vision, Gemini 4 Neon grounded agents, and Gemini Decision 2 safety gates—anchored by deterministic Python. Trustworthy AI for real finance. Thank you."

---

## On-Stage Contingencies

- **API rate limit (`429`) or slow conference Wi-Fi:**
  - Both `gemini-helium` extraction and `gemini-4-neon` streaming include built-in exponential backoff retries and live status updates (`#global-status` / trace timeline). Wait 2–3 seconds rather than refreshing (**do NOT hard-refresh** if Wi-Fi drops completely so loaded UI/Markdown scripts stay resident in memory).
  - If Wi-Fi drops completely during Act 1, show **`01 · Signed e-Invoice QR`** (100% local OpenCV + RS256, `0` network calls), **`Run GSTR-2B Reconciliation`** (100% local Python), and any pre-audited invoice's bounding boxes + deterministic proof cards.
- **Accidentally left Policy on `v1.1` from rehearsal:**
  - Click **`Reset to v1.0`** in Tab 3 (`Immutable Policy Ledger`) — takes under 1 second and re-evaluates open audits with `0` LLM tokens.
- **Panel asks to test a custom file live:**
  - Use the **`+ Upload`** button (or drag-and-drop footer strip) in Tab 1 (prefer **PNG, JPG, or WEBP** on stage so interactive SVG bounding boxes overlay directly on the image; **PDF** also audits end-to-end) and **`Upload PR & 2B`** in Tab 2 to reconcile custom CSV/JSON statements. Click **`Reset to Sample Dataset`** to return cleanly to the bundled fixtures.

---

## 5 Fast Judge Q&A Answers

1. **"Doesn't ClearTax, Zoho Books, or Tally already do this — and doesn't DRC-01C compare GSTR-3B vs. 2B rather than Purchase Register?"**
   > "Incumbents reconcile clean ERP tables after booking; FinAudit catches defects at messy PDF/photo intake—including authentic US SaaS invoices with zero Indian GST hints—simulates Purchase Register as a pre-filing GSTR-3B proxy to prevent Rule 88D notices before filing (or draft Part B replies once triggered), and previews the rupee blast radius of new CBIC circulars before a CA pushes them live."

2. **"Why use three Gemini models plus Python — and how does Tier 0 verify production NIC-IRP e-Invoice QRs?"**
   > "Each tier matches task cost and risk: zero-token RS256 crypto for signed QRs (in production, verifying against NIC's published IRP public key from `einvoice1.gst.gov.in`, and when an external IRP cert isn't loaded locally, cross-checking decoded JWT claims against OCR), fast stateless `gemini-helium` (`store=False`) for verbatim perception, `gemini-4-neon` for grounded legal reasoning, `gemini-decision-2` for zero-output-token short-circuit gating, and `Decimal` Python so rupee math never hallucinates."

3. **"What happens when a new CBIC circular is too complex for parameter config?"**
   > "It's refused safely rather than guessed: `gemini-decision-2` blocks non-binding or undated circulars in under a second with zero output tokens—short-circuiting `gemini-4-neon` completely—and classifies out-of-schema circulars as `ADVISORY_NEEDS_CODE_PR` under `BLOCKED_GUARDRAIL`, surfacing the exact escalation reason for engineering review."

4. **"How does DPDP Shield handle raw invoice images during OCR and vendor contact PII in Tab 2?"**
   > "Two-zone boundary: Tier 2 multimodal perception (`gemini-helium`) sets `store=False` so raw document pixels are processed statelessly with zero server-side interaction retention, while our deterministic in-memory `DPDPShield` masks all extracted and ERP vendor-master contact/remittance fields (PAN, sole-proprietor `'P'`-PAN GSTIN segments, phone, email, UPI, bank/IFSC) before any stateful `gemini-4-neon` reasoning prompt, tool output, or external Google Search leaves the server—then re-hydrates locally for the CA."

5. **"Under Rule 88D (50th GST Council), doesn't portal DRC-01C require *both* `>20%` AND `>₹25 Lakhs`, and how do GSTR-3B RCM tables split Domestic GTA vs. Foreign SaaS?"**
   > "GSTN's portal batch fires Part A when excess ITC breaches *both* `>20%` and `>₹25L`; FinAudit intentionally defaults to a conservative CFO pre-filing early-warning `OR` rule (`>20%` *or* `>₹25L`, configurable in Policy Gate) so mid-market teams catch `121%` spikes before filing GSTR-3B. For RCM, both discharge output tax in Cash Ledger via Table `3.1(d)`, while ITC maps to **Table `4(A)(2)`** (*Import of services*) for Foreign SaaS (`06`) and **Table `4(A)(3)`** (*other RCM*) for Domestic GTA (`05`)."
