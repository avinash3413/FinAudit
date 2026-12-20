# FinAudit Live Verification Log (`verify-and-polish`)

**Date:** 2026-12-20  
**Branch:** `verify-and-polish`  
**Server:** `127.0.0.1:8080` (`FINAUDIT_SESSION_ISOLATION` unset/off, `FINAUDIT_DEMO_MODE` unset/off, fresh `finaudit.db`, `SET_COOKIE: None`)  
**Baseline Offline Tests:** `56 passed in 2.48s` (`python -m pytest -q`)

---

## Phase A1 — `google-genai` SDK & Decisions API Check

| Item | Result |
| --- | --- |
| Installed `google-genai` | `3.12.0` (latest on PyPI) |
| `hasattr(client, "decisions")` (`api_version="v1beta"`) | `True` |
| `hasattr(client.decisions, "create")` | `True` |
| `requirements.txt` pin (`google-genai>=3.8.0`) | Wheel check on `3.8.0`: **ships `decisions` (`True`)** |
| `bool(cfg.GEMINI_API_KEY)` | `True` (key value never printed/logged) |

---

## Phase A2 — Real `gemini-decision-2` Gate & `gemini-4-neon` Parse on 3 Fixtures

Thresholds (unchanged): `fits_parameter_schema >= 0.60`, `has_explicit_effective_date >= 0.55`, `is_binding_notification >= 0.50`.

| Fixture ID | `status` | `fits` (conf) | `date` (conf) | `binding` (conf) | `gate_passed` | `patch.classification` | `effective_from` / `effective_to` | Parsed HSN Overrides | Blast Flipped / `net_itc_delta` | Tokens | Latency |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `fixture_unlock_392690` | `PENDING` | `0.9878` (`0.9878`) | `0.9929` (`0.9929`) | `0.9464` (`0.9464`) | `True` | `EXECUTABLE_POLICY_DIFF` | `2025-09-22` / `2026-12-31` | `392690 -> [12.0, 18.0]` | `1` / `+12000.0` (`PC-26-0318: cleared GST2_LEGACY_12PCT_WATCH`) | `3275` | `10,634 ms` |
| `fixture_tighten_820750` | `PENDING` | `0.9905` (`0.9905`) | `0.9942` (`0.9942`) | `0.9566` (`0.9566`) | `True` | `EXECUTABLE_POLICY_DIFF` | `2026-11-15` / `None` | `820750 -> [5.0]` | `1` / `-27000.0` (`MT-2026-0204: added HSN_820750_RATE_18PCT_WATCH`) | `3065` | `8,515 ms` |
| `fixture_guardrail_block` | `BLOCKED_GUARDRAIL` | `0.0085` (`0.9915`) | `0.0034` (`0.9966`) | `0.0047` (`0.9953`) | `False` | `ADVISORY_NEEDS_CODE_PR` | `None` / `None` | `[]` | `0` / `0.0` | `291` (Decision-2 only; `0` Neon parse tok) | `276 ms` |

**Finding on `"Synthetic Demo Notification DEMO-0x/2026-CT(Rate)"`:**  
Did **not** drop `is_binding_notification` below `0.50` or within `0.10` of any threshold (`0.9464` on fixture 1, `0.9566` on fixture 2). **B2 trigger not met (`SKIPPED`).**

---

## Phase A3 — Live Scan Citations (Before Allowlist Filter)

Temporary logger recorded `(hostname, title)` only (reverted cleanly after capture).

| Query | HTTP / Status | `source_verified` | Kept / Discarded | Raw `(hostname, title)` Before Allowlist | Tokens | Latency |
| --- | --- | --- | --- | --- | --- | --- |
| `"CBIC Central Tax Rate Notification Rule 88D Rule 47A"` | `200` / `BLOCKED_GUARDRAIL` | `False` | `0` kept / `3` discarded | `("vertexaisearch.cloud.google.com", "cbic.gov.in")`, `("taxguru.in", "https://taxguru.in/goods-and-service-tax/important-amendments-cgst-rules.html")`, `("studycafe.in", "https://studycafe.in/rcm-self-invoice-required-to-be-generated-within-30-days-cbic-notifies-new-rule-350087.html")` | `2296` | `24,573 ms` |
| `"CBIC circular GST rate notification 2026"` | `200` / `BLOCKED_GUARDRAIL` | `False` | `0` kept / `2` discarded | `("vertexaisearch.cloud.google.com", "cbic.gov.in")`, `("gazettetracker.com", "https://gazettetracker.com/g/CG-DL-E-31122025-268978")` | `2324` | `17,462 ms` |
| `"GST Rule 37 180 days notification"` | `500` (2/2 attempts) | N/A | N/A | Upstream Gemini `BadRequestError: 400 {'message': 'Request blocked due to copyright/recitation content. Please modify your input and retry.', 'code': 'recitation'}` | N/A | N/A |

**Finding:** Queries 1 and 2 returned genuine `cbic.gov.in` citations wrapped inside **`vertexaisearch.cloud.google.com`** Google grounding redirect URLs, which `is_allowed_source(url)` rejected because the redirect host itself is not `cbic.gov.in` / `cbic-gst.gov.in`. **B1 trigger MET.**

---

## Phase B1 — After SSRF-Safe Grounding Redirect Resolver (`vertexaisearch.cloud.google.com`)

| Query | Before B1 | After B1 | Resolved URL | `source_verified` | Gate / Status | Tokens / Latency |
| --- | --- | --- | --- | --- | --- | --- |
| `"CBIC Central Tax Rate Notification Rule 88D Rule 47A"` | `0` kept / `3` discarded (`False`) | **`1` kept** | `https://taxinformation.cbic.gov.in/content/html/tax_repository/gst/rules/cgst_rules/active/chapter6/rule47a_v1.00.html` | **`True`** | `PENDING` (`fits=0.9744`, `date=0.9724`, `binding=0.8719`) | `5538` / `29,711 ms` |
| `"CBIC circular GST rate notification 2026"` | `0` kept / `2` discarded (`False`) | **`1` kept** | `https://taxinformation.cbic.gov.in/view-pdf/1003357/ENG/Circulars` | **`True`** | `BLOCKED_GUARDRAIL` (`fits=0.9728`, `date=0.0117`, `binding=0.9917` — no explicit effective date) | `2768` / `20,390 ms` |
| `"GST Rule 37 180 days notification"` | `500` (`400 recitation`) | `500` (`400 recitation`) | N/A | N/A | Upstream Gemini copyright/recitation block | N/A / `16,257 ms` |

## Phase B2 — Fixture Gate Margin Check

**`SKIPPED`** — Both `fixture_unlock_392690` (`fits=0.9878`, `date=0.9929`, `binding=0.9464`) and `fixture_tighten_820750` (`fits=0.9905`, `date=0.9942`, `binding=0.9566`) cleared all thresholds (`0.60 / 0.55 / 0.50`) by `>0.35`. No fixture wording changes needed.

### B1 Direct Read-Only `discover_live_cbic_with_neon` Kept/Discarded Follow-Up
- `"CBIC Central Tax Rate Notification Rule 88D Rule 47A"`: `kept=0`, `discarded=0`, `tok=1309` (Gemini Search returned no annotations on that specific sample call; non-deterministic web retrieval).
- `"CBIC circular GST rate notification 2026"`: `kept=1`, `discarded=1`, `tok=2205`, `urls=['https://taxinformation.cbic.gov.in/view-pdf/1010798/ENG/Notifications']`.

## Phase B3 — Provenance Badge Polish & SDK Pin
- Renamed `'CBIC-domain source'` → `'CBIC-domain citation'` in `static/app.js` and added assertion in `tests/test_enterprise_trust.py` (`57 passed in 2.68s`).
- Kept `requirements.txt` at `google-genai>=3.8.0` (verified wheel contains `decisions`).

---

## Phase C — Browser Run-of-Show (`1440×900`, `agent-browser`, Spotless DB)

Server: `127.0.0.1:8080`, `FINAUDIT_SESSION_ISOLATION=0`, `FINAUDIT_DEMO_MODE=0`, `cfg.DB_PATH=/tmp/finaudit.db` reset to `v1.0` (`0` proposals, `0` audits).

| Beat | Action | Measured Wall-Clock | Result / Tokens |
| --- | --- | --- | --- |
| Beat 1A | Click `01 · Signed e-Invoice QR` | **`74 ms`** (`43 ms` backend) | `PASS` · `TIER_0_FAST_PATH` · `0 tok` · `₹36,000` protected |
| Beat 1B | Click `04 · GSTIN & ₹150 Math Variance` | **`6,253 ms`** (`6,226 ms` backend) | `BLOCK` · `TIER_3_HUMAN_REVIEW` · `5,129 tok` · `₹12,600` at risk · `Supplier GSTIN` chip clicked |
| Beat 1C | Click `06 · Foreign SaaS (RCM)` | **`5,903 ms`** backend | `WARN_BLOCK` · `5,013 tok` · `₹15,480` RCM cash tax |
| Pre-stage `03` | Click `03 · Legacy 12% GST Slab` | **`6,001 ms`** backend | `BLOCK` · `5,161 tok` (`4/6 audited`) |
| Beat 2A | Click `Run GSTR-2B Reconciliation` | `< 1 s` (verified `reconVisible: true` on 1s poll) | `DRC-01C Triggered` · `₹2,06,999.25` (`+121.48%`) |
| Beat 2B | Click `Draft DRC-01C Part B Reply` | **`28.4 s`** first md · **`45.8 s`** `Completed` | `DPDP Shield · 11 PII fields masked` (by `10.9 s`) · `35,215 tok` · `4,884` chars md |
| Beat 3A | Click `MoF Consultation Draft (Undated · Non-Binding)` | **`≤ 683 ms`** | `LOCKED · BLOCKED` · `gemini-decision-2 · Neon short-circuited (0 tok)` · `291 tok` |
| Beat 3B Stage | Click `HSN 392690 Transitional 12% Slab (+₹12,000 ITC)` | **`10,685 ms`** | `GATE PASSED` · `1` flip · `+₹12,000` · `3,271 tok` |
| Beat 3B RBAC | Toggle `Junior Associate` → `Partner CA` | Instant (sync DOM) | `Locked · Partner CA Required` (`disabled=true`) → `Approve & Activate` (`disabled=false`) |
| Beat 3B Approve | Click `Approve & Activate` | **`≤ 1,689 ms`** | `Policy v1.1` · `₹36,000 → ₹48,000` (`+₹12,000`) · `54,080 LLM tok` exact total |
| Beat 3B Rollback | Click `Reset to v1.0` | **`≤ 1,383 ms`** | `Policy v1.0` · `₹48,000 → ₹36,000` restored |

### Observations & Minor Mismatches Found
1. **Live scan Query 3 (`"GST Rule 37 180 days notification"`)**: Upstream Gemini API returned HTTP `400` (`code: 'recitation'`, surfaced as HTTP `500`) on 2/2 attempts before and after B1.
2. **Staged Proposal Queue subtext**: `formatProposalSource('fixture')` in `static/app.js` renders `'CBIC Circular'` next to the `SYNTHETIC DEMO` pill in the bottom-left queue row (minor copy inconsistency; top card heading is already `'SYNTHETIC DEMO NOTIFICATIONS'`).
3. **Scroll framing in `02_act2_drc01c_defense.png`**: DRC-01C banner, buckets, reconciliation rows, trace (`Completed`), `DPDP Shield · 11 PII fields masked`, and `cbic.gov.in` citations all fit cleanly; the `Form GST DRC-01C Part B Draft` header and action buttons are visible at the bottom-right with the table below the fold.
4. **Console errors in Act 1**: `errors: []`.

### Screenshots Replaced (`1440×900` RGB, Verified via `PIL.Image` & Visual Read)
- `docs/screenshots/01_act1_trap_bboxes.png` — `(1440, 900) RGB`, spotless `Policy v1.0` (`0` pending), `04` red bboxes, `Supplier GSTIN` highlighted.
- `docs/screenshots/02_act2_drc01c_defense.png` — `(1440, 900) RGB`, `Completed`, `11 PII fields masked`, `35,215 tok`.
- `docs/screenshots/03_act3_guardrail_block.png` — `(1440, 900) RGB`, `SYNTHETIC DEMO NOTIFICATIONS`, `Neon short-circuited (0 tok)`, `291 tok`.
- `docs/screenshots/04_act3_policy_v1_1_blast.png` — `(1440, 900) RGB`, `Policy v1.1` active, `₹48,000` (`+₹12,000` jump), `54,080 LLM tok`.
