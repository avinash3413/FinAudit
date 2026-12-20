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
