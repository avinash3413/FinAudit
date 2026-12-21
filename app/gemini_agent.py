"""Autonomous Gemini 4 Investigation & Legal Resolution Agent.

Uses `google-genai` Interactions API with:
- Configurable reasoning model (`GEMINI_AGENT_MODEL`, default `gemini-4-neon`)
- Thinking summaries (`thinking_level` + `thinking_summaries="auto"`)
- Real-time SSE streaming of thoughts, deterministic tool calls, tool results,
  Google Search CBIC grounding citations, and copy-ready work products.
"""

from __future__ import annotations

import asyncio
import contextvars
import csv
import io
import json
import threading
import time
import uuid
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, AsyncGenerator, Optional

from google import genai

from app import db
from app.config import (
    GEMINI_AGENT_MODEL,
    GEMINI_AGENT_THINKING_LEVEL,
    GEMINI_API_KEY,
    GSTR2B_JSON_PATH,
    PR_CSV_PATH,
)
from app.gemini_extractor import _get_retryable_reason
from app.models import AgentResolution
from app.privacy import DPDPShield
from app.reconciler import (
    get_active_recon_inputs,
    normalize_gstr2b_payload,
    normalize_invoice_no,
    reconcile_active_dataset,
)
from app.verifier import evaluate_bitemporal_slab

# Synthetic vendor contact & remittance metadata (masked in-memory by DPDPShield before leaving the server).
DEMO_VENDOR_CONTACTS: dict[str, dict[str, str]] = {
    "01_einvoice_valid_qr.png": {
        "billing_email": "ar.desk@vanguardcompute.in",
        "contact_phone": "+91-98450-11204",
        "remittance_note": "Bank A/c: 50200048192834 | IFSC: HDFC0001204",
    },
    "02_messy_scan_valid.png": {
        "billing_email": "accounts@mechtechtooling.in",
        "contact_phone": "+91-98220-44190",
        "remittance_note": "Bank A/c: 003905018294 | IFSC: ICIC0000039",
    },
    "03_gst2_legacy_12pct.png": {
        "billing_email": "gst.billing@polycraftmoulds.in",
        "contact_phone": "+91-98230-31809",
        "remittance_note": "Bank A/c: 60128840192731 | IFSC: KKBK0000642",
    },
    "04_bad_gstin_and_math.png": {
        "billing_email": "finance@unitechhydraulics.in",
        "contact_phone": "+91-98250-77412",
        "remittance_note": "Bank A/c: 30981234567890 | IFSC: SBIN0004129",
    },
    "05_rcm_domestic_gta.png": {
        "billing_email": "dispatch@shreeganeshroadways.in",
        "contact_phone": "+91-97650-88410",
        "proprietor_pan": "ABCPK8841M",
        "remittance_note": "Bank A/c: 44120987654321 | IFSC: BKID0000441",
    },
    "06_rcm_foreign_saas.png": {
        "billing_email": "billing@cloudvector.io",
        "contact_phone": "+91-98111-12104",
        "remittance_note": "Correspondent A/c: 99001122334455 | IFSC: CITI0000002",
    },
}

DEMO_RECON_VENDOR_CONTACTS: list[dict[str, str]] = [
    {
        "invoice_no": "CAPEX/26/9901",
        "supplier_name": "Kinetix CNC Machinery India Pvt Ltd",
        "billing_email": "ar@kinetixcnc.in",
        "contact_phone": "+91-98251-99012",
        "remittance_note": "Bank A/c: 50200077889911 | IFSC: HDFC0000845",
    },
    {
        "invoice_no": "OLD/26/0112",
        "supplier_name": "Deccan Industrial Alloys Pvt Ltd",
        "billing_email": "receivables@deccanalloys.in",
        "contact_phone": "+91-98221-01129",
        "remittance_note": "Bank A/c: 31459900112233 | IFSC: SBIN0001024",
    },
    {
        "invoice_no": "LR-2026-8841",
        "supplier_name": "Shree Ganesh Roadways & Logistics",
        "billing_email": "dispatch@shreeganeshroadways.in",
        "contact_phone": "+91-97650-88410",
        "proprietor_pan": "ABCPK8841M",
        "proprietor_gstin_note": "27ABCPK8841M1Z2 (Unregistered GTA proprietor record)",
    },
]

SYSTEM_INSTRUCTION = """You are FinAudit's Senior Indian Chartered Accountant & GST Litigation Specialist.
Your job is to autonomously investigate flagged GST invoices or Purchase Register vs GSTR-2B mismatches
and produce a crisp, copy-ready legal or operational work product.

MANDATORY RULES:
1. ZERO HALLUCINATED RUPEE MATH: ALWAYS call the deterministic Python tools FIRST to pull exact
   verified invoice figures, GSTIN checksum diagnostics, arithmetic deltas, RCM 30-day deadlines,
   and PR vs GSTR-2B reconciliation buckets. Quote rupee amounts ONLY from tool outputs.
2. LIVE STATUTORY GROUNDING: Use Google Search to verify current Indian GST provisions and CBIC
   notifications relevant to the issue (e.g., CGST Act Sec 16(2)(aa), Sec 17(5), Sec 31(3)(f),
   Rule 37, Rule 47A, Rule 88D / Form DRC-01C Part B, and the GST 2.0 56th GST Council abolition
   of the 12% slab effective 22 Sep 2025). Cite exact statutory sections and notification/circular references.
3. WORK PRODUCT FORMAT (produce ONE clean Markdown deliverable):
   - `vendor_email`: Formal ready-to-send Vendor Discrepancy Email with Subject line, exact invoice
     details, bulleted rupee/checksum/GST 2.0 slab proof, exact corrective action demanded (e.g.,
     revised invoice / credit note / debit note), and a 7-day compliance deadline.
   - `rcm_checklist`: Ready-to-execute Rule 47A Self-Invoice & Cash Ledger Compliance Pack with exact
     deadline date, days remaining, exact CGST/SGST or IGST payable via Electronic Cash Ledger only,
     GSTR-3B Table 3.1(d) & ITC Table 4(A)(2) (Import of Services) / Table 4(A)(3) (Domestic RCM) reporting entries, and a printable draft self-invoice template.
   - `drc01c_reply`: Formal **Form GST DRC-01C Part B Legal Defense Reply** addressed to the
     Jurisdictional Proper Officer, with a concise summary variance table reconciling PR vs GSTR-2B
     across Buckets 1–4 + RCM Table 4(A)(3) exclusion, statutory defenses (Rule 88D, Sec 16(2)(aa),
     Rule 37 tracking for unpaid >180d, IMS Pending CN warning, Sec 17(5) reversal), and prayer.
   - `auto`: Choose the most appropriate deliverable above based on the compliance codes found.
4. CONCISE EXECUTIVE LENGTH: Keep the final Markdown deliverable crisp, high-signal, and immediately actionable (350–600 words max, using a compact Markdown summary table for rupee figures) so a CA can copy/file it in seconds.
5. DPDP PRIVACY TOKENS: When DPDP Shield is active, personal/vendor PII in prompts and tool outputs is replaced with tokens like <PAN_1>, <PHONE_1>, <EMAIL_1>, <UPI_1>, and <BANK_1>. Treat them as exact verified identifiers and include those exact tokens verbatim (e.g. To: <EMAIL_1>, Phone: <PHONE_1>, PAN: <PAN_1>, UPI: <UPI_1>, Bank: <BANK_1>) in your Markdown deliverable—FinAudit re-hydrates them locally on the CA's server.
"""

LOCAL_TOOL_DECLARATIONS: list[dict[str, Any]] = [
    {
        "type": "function",
        "name": "get_invoice_audit_details",
        "description": "Retrieve the full extracted invoice fields and deterministic Python verification report (Mod-36 GSTIN check, exact math deltas, GST 2.0 slab result, RCM deadline, ₹ ITC at risk) for a saved audit_id.",
        "parameters": {
            "type": "object",
            "properties": {
                "audit_id": {"type": "string", "description": "The FinAudit invoice audit_id."}
            },
            "required": ["audit_id"],
        },
    },
    {
        "type": "function",
        "name": "lookup_purchase_register",
        "description": "Look up an invoice in the company's Purchase Register CSV (supports exact or normalized invoice number matching).",
        "parameters": {
            "type": "object",
            "properties": {
                "invoice_no": {"type": "string", "description": "Invoice number to search."},
                "supplier_gstin": {"type": "string", "description": "Optional supplier GSTIN filter."},
            },
            "required": ["invoice_no"],
        },
    },
    {
        "type": "function",
        "name": "lookup_gstr2b",
        "description": "Look up an invoice in the latest GSTR-2B JSON statement (checks filing presence, tax heads, IMS status, and Sec 17(5) eligibility).",
        "parameters": {
            "type": "object",
            "properties": {
                "invoice_no": {"type": "string", "description": "Invoice number to search."},
                "supplier_gstin": {"type": "string", "description": "Optional supplier GSTIN filter."},
            },
            "required": ["invoice_no"],
        },
    },
    {
        "type": "function",
        "name": "get_reconciliation_summary",
        "description": "Get the full 4-bucket PR vs GSTR-2B reconciliation summary, exact ₹ ITC variance, DRC-01C trigger status, Bucket 3 missing invoices, Bucket 4 compliance/IMS/Sec 17(5) rows, and excluded RCM Table 4(A)(3) rows.",
        "parameters": {
            "type": "object",
            "properties": {
                "run_id": {
                    "type": "string",
                    "description": "Optional specific reconciliation run_id to fetch (defaults to latest run).",
                }
            },
        },
    },
    {
        "type": "function",
        "name": "check_bitemporal_gst_slab",
        "description": "Deterministically evaluate whether a GST rate slab is valid on a given ISO date (YYYY-MM-DD) under the active policy version (including HSN-scoped overrides and GST 2.0 cutoff).",
        "parameters": {
            "type": "object",
            "properties": {
                "gst_rate": {"type": "number", "description": "GST percentage rate, e.g., 12, 18, 5, 28, 40."},
                "effective_date": {"type": "string", "description": "ISO date YYYY-MM-DD."},
                "hsn_code": {"type": "string", "description": "Optional HSN or SAC code (e.g. '392690') so active HSN-scoped policy rate overrides are applied."},
            },
            "required": ["gst_rate", "effective_date"],
        },
    },
]

ALL_TOOLS: list[dict[str, Any]] = [{"type": "google_search"}, *LOCAL_TOOL_DECLARATIONS]


def _execute_local_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Execute one of the read-only deterministic Python tools."""
    try:
        if name == "get_invoice_audit_details":
            audit_id = str(args.get("audit_id", "")).strip()
            rec = db.get_audit(audit_id)
            if not rec:
                return {"found": False, "error": f"No audit record found for audit_id='{audit_id}'"}
            ex = rec.extraction
            extracted_contact: dict[str, str] = {}
            if ex.supplier_email:
                extracted_contact["billing_email"] = ex.supplier_email
            if ex.supplier_phone:
                extracted_contact["contact_phone"] = ex.supplier_phone
            if ex.supplier_pan:
                extracted_contact["supplier_pan"] = ex.supplier_pan
            if ex.upi_id:
                extracted_contact["upi_id"] = ex.upi_id
            if ex.bank_account or ex.bank_ifsc:
                remit_parts = []
                if ex.bank_account:
                    remit_parts.append(f"Bank A/c: {ex.bank_account}")
                if ex.bank_ifsc:
                    remit_parts.append(f"IFSC: {ex.bank_ifsc}")
                extracted_contact["remittance_note"] = " | ".join(remit_parts)
            contact = {**(DEMO_VENDOR_CONTACTS.get(rec.filename) or {}), **extracted_contact}
            payload: dict[str, Any] = {
                "found": True,
                "audit_id": rec.audit_id,
                "filename": rec.filename,
                "extraction": rec.extraction.model_dump(exclude={"bounding_boxes"}),
                "verification": rec.verification.model_dump(),
            }
            if contact:
                payload["vendor_contact_and_remittance"] = contact
            return payload

        if name == "lookup_purchase_register":
            inv_q = str(args.get("invoice_no", "")).strip().upper()
            norm_q = normalize_invoice_no(inv_q)
            gstin_q = str(args.get("supplier_gstin", "")).strip().upper()
            source_mode, pr_text, _, pr_fn, _ = get_active_recon_inputs()
            matches = []
            for row in csv.DictReader(io.StringIO(pr_text.lstrip("\ufeff"))):
                r_inv = str(row.get("invoice_no", "")).strip().upper()
                r_gstin = str(row.get("supplier_gstin", "")).strip().upper()
                if gstin_q and r_gstin != gstin_q:
                    continue
                if r_inv == inv_q or (norm_q and normalize_invoice_no(r_inv) == norm_q):
                    matches.append(dict(row))
            return {"found": bool(matches), "dataset_source": source_mode, "pr_filename": pr_fn, "matches": matches}

        if name == "lookup_gstr2b":
            inv_q = str(args.get("invoice_no", "")).strip().upper()
            norm_q = normalize_invoice_no(inv_q)
            gstin_q = str(args.get("supplier_gstin", "")).strip().upper()
            source_mode, _, g2b_text, _, g2b_fn = get_active_recon_inputs()
            payload = normalize_gstr2b_payload(json.loads(g2b_text.lstrip("\ufeff")))
            matches = []
            for rec in payload.get("records", []):
                r_inv = str(rec.get("invoice_no", "")).strip().upper()
                r_gstin = str(rec.get("supplier_gstin", "")).strip().upper()
                if gstin_q and r_gstin != gstin_q:
                    continue
                if r_inv == inv_q or (norm_q and normalize_invoice_no(r_inv) == norm_q):
                    matches.append(rec)
            return {
                "found": bool(matches),
                "dataset_source": source_mode,
                "gstr2b_filename": g2b_fn,
                "return_period": payload.get("return_period"),
                "matches": matches,
            }

        if name == "get_reconciliation_summary":
            req_run_id = str(args.get("run_id", "") or "").strip()
            recon = (
                db.get_reconciliation(req_run_id)
                if req_run_id
                else None
            ) or db.get_latest_reconciliation() or reconcile_active_dataset()
            data = recon.model_dump()
            if recon.dataset_source == "sample":
                data["vendor_contacts"] = [dict(c) for c in DEMO_RECON_VENDOR_CONTACTS]
            return data

        if name == "check_bitemporal_gst_slab":
            rate = float(args.get("gst_rate", 0.0))
            eff = date.fromisoformat(str(args.get("effective_date", "2026-12-18"))[:10])
            hsn_code = str(args.get("hsn_code", "") or "").strip() or None
            active_pol = db.get_active_policy()
            res = evaluate_bitemporal_slab(rate, eff, hsn_code=hsn_code, policy=active_pol.parameters)
            res["policy_version_id"] = active_pol.version_id
            return res

        return {"error": f"Unknown tool: {name}"}
    except Exception as exc:
        return {"error": f"Tool execution error in {name}: {exc}"}


def _build_initial_prompt(target_type: str, target_id: str, artifact_type: str) -> str:
    if target_type == "invoice":
        rec = db.get_audit(target_id)
        inv_hint = f" (filename={rec.filename}, invoice_no={rec.extraction.invoice_no})" if rec else ""
        return (
            f"Investigate invoice audit_id='{target_id}'{inv_hint}.\n"
            f"Requested work product: '{artifact_type}'.\n"
            f"Step 1: Call `get_invoice_audit_details(audit_id='{target_id}')`.\n"
            f"Step 2: Cross-check `lookup_purchase_register` and `lookup_gstr2b` for that invoice (and `check_bitemporal_gst_slab` including `hsn_code` if a GST 2.0 or HSN rate issue is present).\n"
            f"Step 3: Use Google Search to verify exact CBIC circulars / CGST Act sections / GST 2.0 notifications for every flagged compliance code.\n"
            f"Step 4: Deliver the finalized, copy-ready Markdown work product quoting exact verified ₹ figures."
        )
    else:
        return (
            f"Investigate the Purchase Register vs GSTR-2B reconciliation (run_id='{target_id}') "
            f"and draft a comprehensive **Form GST DRC-01C Part B Legal Defense Reply** "
            f"(requested work product: '{artifact_type}').\n"
            f"Step 1: Call `get_reconciliation_summary(run_id='{target_id}')` to inspect exact verified ₹ figures across all buckets.\n"
            f"Step 2: Use Google Search to ground statutory citations for Rule 88D / Form DRC-01C Part B, "
            f"Section 16(2)(aa), Rule 37 (180-day payment reversal), IMS pending credit notes, Section 17(5) blocked credit, "
            f"and RCM Table 4(A)(3) self-invoice exclusion.\n"
            f"Step 3: Produce a formal, filing-ready Markdown DRC-01C Part B Reply with a clean rupee variance table, "
            f"invoice-wise explanation for every Bucket 3, Bucket 4, and RCM excluded row, and a clear prayer."
        )


def _extract_search_citations(step_obj: Any) -> tuple[list[str], list[dict[str, str]]]:
    queries: list[str] = []
    citations: list[dict[str, str]] = []
    st_type = getattr(step_obj, "type", "")
    if st_type == "google_search_call":
        args = getattr(step_obj, "arguments", None)
        if isinstance(args, dict):
            qs = args.get("queries") or []
            if isinstance(qs, list):
                queries.extend(str(q) for q in qs if q)
            elif args.get("query"):
                queries.append(str(args["query"]))
        elif args is not None:
            raw_qs = getattr(args, "queries", None) or []
            if isinstance(raw_qs, (list, tuple)):
                queries.extend(str(q) for q in raw_qs if q)
            single_q = getattr(args, "query", None)
            if single_q and not queries:
                queries.append(str(single_q))
    elif st_type == "google_search_result":
        res = getattr(step_obj, "result", None) or []
        if isinstance(res, list):
            for item in res:
                if isinstance(item, dict):
                    url = str(item.get("url") or item.get("link") or "")
                    title = str(item.get("title") or url or "CBIC / GST Reference")
                    if url:
                        citations.append({"title": title, "url": url})
                else:
                    url = str(getattr(item, "url", "") or getattr(item, "link", "") or "")
                    title = str(getattr(item, "title", "") or url or "CBIC / GST Reference")
                    if url:
                        citations.append({"title": title, "url": url})
    return queries, citations


def _summarize_redacted_snapshot(tool_name: str, masked_res: dict[str, Any]) -> dict[str, Any]:
    """Keep PII-tokenized fields prominent at the top of the redacted proof preview."""
    if tool_name == "get_invoice_audit_details" and isinstance(masked_res, dict):
        ex = masked_res.get("extraction") or {}
        ver = masked_res.get("verification") or {}
        return {
            "stage": tool_name,
            "filename": masked_res.get("filename"),
            "vendor_contact_and_remittance": masked_res.get("vendor_contact_and_remittance"),
            "supplier_gstin": ex.get("supplier_gstin"),
            "buyer_gstin": ex.get("buyer_gstin"),
            "invoice_no": ex.get("invoice_no"),
            "decision": ver.get("decision"),
            "itc_at_risk": ver.get("itc_at_risk"),
        }
    if tool_name == "get_reconciliation_summary" and isinstance(masked_res, dict):
        return {
            "stage": tool_name,
            "run_id": masked_res.get("run_id"),
            "drc01c_triggered": masked_res.get("drc01c_triggered"),
            "drc01c_variance_amount": masked_res.get("drc01c_variance_amount"),
            "vendor_contacts": masked_res.get("vendor_contacts"),
        }
    return {"stage": tool_name, "payload_sent_to_gemini": masked_res}


def _run_agent_stream_sync(
    target_type: str,
    target_id: str,
    artifact_type: str,
    emit: Any,
    model_override: Optional[str] = None,
    base_delay: float = 1.0,
    dpdp_shield: bool = True,
) -> AgentResolution:
    """Synchronous streaming Interactions API loop executed in a worker thread."""
    key = GEMINI_API_KEY.strip()
    if not key:
        raise RuntimeError(
            "GEMINI_API_KEY is not configured. Add it to .env or export GEMINI_API_KEY to run the Gemini 4 Investigation Agent."
        )

    client = genai.Client(api_key=key)
    model_name = (model_override or GEMINI_AGENT_MODEL).strip()
    gen_config: dict[str, Any] = {
        "thinking_level": GEMINI_AGENT_THINKING_LEVEL or "medium",
        "thinking_summaries": "auto",
    }

    shield: Optional[DPDPShield] = DPDPShield(region="asia-south1") if dpdp_shield else None
    redacted_snapshots: list[dict[str, Any]] = []
    thinking_summaries: list[str] = []
    tool_trace: list[dict[str, Any]] = []
    search_citations: list[dict[str, str]] = []
    seen_urls: set[str] = set()
    raw_markdown_parts: list[str] = []
    rehydrate_holdback = ""
    total_tokens = 0
    max_retries = 3

    emit("status", {"message": f"Starting {model_name} investigation ({artifact_type})…", "model": model_name})

    def _emit_dpdp() -> None:
        if shield is not None:
            emit(
                "dpdp_shield",
                {
                    **shield.metadata(),
                    "redacted_payload": json.dumps(redacted_snapshots, indent=2)[:4000],
                },
            )
        else:
            emit(
                "dpdp_shield",
                {
                    "enabled": False,
                    "masked_count": 0,
                    "counts_by_type": {},
                    "placeholders": [],
                    "region": "asia-south1",
                    "redacted_payload": "",
                },
            )

    def _execute_turn(
        turn_num: int,
        turn_input: Any,
        prev_id: Optional[str],
        include_tools: bool,
    ) -> tuple[Optional[str], list[dict[str, Any]]]:
        nonlocal total_tokens, rehydrate_holdback
        create_kwargs: dict[str, Any] = {
            "model": model_name,
            "input": turn_input,
            "system_instruction": SYSTEM_INSTRUCTION,
            "generation_config": gen_config,
            "stream": True,
        }
        if include_tools:
            create_kwargs["tools"] = ALL_TOOLS
        if prev_id:
            create_kwargs["previous_interaction_id"] = prev_id

        for attempt in range(max_retries + 1):
            turn_id: Optional[str] = None
            pending_fc_by_idx: dict[int, dict[str, Any]] = {}
            completed_fcs: list[dict[str, Any]] = []
            turn_thought_buf: list[str] = []
            active_step_types: dict[int, str] = {}
            turn_tokens = 0
            turn_emitted_answer = False
            fallback_output_text = ""

            try:
                stream = client.interactions.create(**create_kwargs)
                for event in stream:
                    etype = getattr(event, "event_type", "")

                    if etype == "interaction.created":
                        inter = getattr(event, "interaction", None)
                        if inter is not None:
                            turn_id = getattr(inter, "id", None) or turn_id

                    elif etype == "step.start":
                        idx = getattr(event, "index", -1)
                        step = getattr(event, "step", None)
                        if step is None:
                            continue
                        stype = getattr(step, "type", "")
                        active_step_types[idx] = stype

                        if stype == "function_call":
                            fc_id = getattr(step, "id", None) or f"call_{uuid.uuid4().hex[:8]}"
                            fc_name = getattr(step, "name", "")
                            init_args = getattr(step, "arguments", None)
                            pending_fc_by_idx[idx] = {
                                "id": fc_id,
                                "name": fc_name,
                                "args_obj": init_args if isinstance(init_args, dict) and init_args else None,
                                "args_buf": "",
                            }
                        elif stype == "google_search_call":
                            qs, _ = _extract_search_citations(step)
                            if qs:
                                emit("search", {"queries": qs, "results": []})
                        elif stype == "google_search_result":
                            _, cits = _extract_search_citations(step)
                            new_cits = []
                            for c in cits:
                                if c["url"] not in seen_urls:
                                    seen_urls.add(c["url"])
                                    search_citations.append(c)
                                    new_cits.append(c)
                            if new_cits:
                                emit("search", {"queries": [], "results": new_cits})

                    elif etype == "step.delta":
                        idx = getattr(event, "index", -1)
                        delta = getattr(event, "delta", None)
                        if delta is None:
                            continue
                        dtype = getattr(delta, "type", "")

                        if dtype == "thought_summary":
                            text_chunk = ""
                            content = getattr(delta, "content", None)
                            if content is not None and getattr(content, "text", None):
                                text_chunk = str(content.text)
                            elif getattr(delta, "text", None):
                                text_chunk = str(delta.text)
                            if text_chunk:
                                turn_thought_buf.append(text_chunk)
                                emit("thought", {"text": text_chunk, "turn": turn_num})

                        elif dtype == "arguments_delta":
                            chunk = getattr(delta, "arguments", "")
                            if idx in pending_fc_by_idx and chunk:
                                pending_fc_by_idx[idx]["args_buf"] += str(chunk)

                        elif dtype == "google_search_call":
                            args = getattr(delta, "arguments", None)
                            qs = []
                            if isinstance(args, dict):
                                qs = args.get("queries") or ([args["query"]] if args.get("query") else [])
                            elif args is not None:
                                raw_qs = getattr(args, "queries", None) or []
                                qs = list(raw_qs) if isinstance(raw_qs, (list, tuple)) else []
                                single_q = getattr(args, "query", None)
                                if single_q and not qs:
                                    qs = [single_q]
                            clean_qs = [str(q) for q in qs if q]
                            if clean_qs:
                                emit("search", {"queries": clean_qs, "results": []})

                        elif dtype == "google_search_result":
                            raw_res = getattr(delta, "result", None) or []
                            new_cits = []
                            if isinstance(raw_res, list):
                                for item in raw_res:
                                    url = str(
                                        (item.get("url") or item.get("link") or "")
                                        if isinstance(item, dict)
                                        else (getattr(item, "url", "") or getattr(item, "link", "") or "")
                                    )
                                    title = str(
                                        (item.get("title") or url or "CBIC / GST Reference")
                                        if isinstance(item, dict)
                                        else (getattr(item, "title", "") or url or "CBIC / GST Reference")
                                    )
                                    if url and url not in seen_urls:
                                        seen_urls.add(url)
                                        cit = {"title": title, "url": url}
                                        search_citations.append(cit)
                                        new_cits.append(cit)
                            if new_cits:
                                emit("search", {"queries": [], "results": new_cits})

                        elif dtype == "text_annotation_delta":
                            annos = getattr(delta, "annotations", None) or []
                            new_cits = []
                            for a in annos:
                                if isinstance(a, dict):
                                    url = str(a.get("url") or "")
                                    title = str(a.get("title") or url or "CBIC / GST Reference")
                                else:
                                    url = str(getattr(a, "url", "") or "")
                                    title = str(getattr(a, "title", "") or url or "CBIC / GST Reference")
                                if url and url not in seen_urls:
                                    seen_urls.add(url)
                                    cit = {"title": title, "url": url}
                                    search_citations.append(cit)
                                    new_cits.append(cit)
                            if new_cits:
                                emit("search", {"queries": [], "results": new_cits})

                        elif dtype == "text":
                            t = getattr(delta, "text", "")
                            if t:
                                turn_emitted_answer = True
                                t_str = str(t)
                                raw_markdown_parts.append(t_str)
                                if shield is not None:
                                    emit_txt, rehydrate_holdback = shield.stream_rehydrate_chunk(
                                        t_str, rehydrate_holdback
                                    )
                                    if emit_txt:
                                        emit("answer_delta", {"text": emit_txt})
                                else:
                                    emit("answer_delta", {"text": t_str})

                    elif etype == "step.stop":
                        idx = getattr(event, "index", -1)
                        if idx in pending_fc_by_idx:
                            fc = pending_fc_by_idx.pop(idx)
                            parsed_args: dict[str, Any] = {}
                            if fc["args_obj"]:
                                parsed_args = fc["args_obj"]
                            elif fc["args_buf"].strip():
                                try:
                                    parsed_args = json.loads(fc["args_buf"])
                                except json.JSONDecodeError:
                                    parsed_args = {"raw": fc["args_buf"]}
                            completed_fcs.append({"id": fc["id"], "name": fc["name"], "arguments": parsed_args})
                        if active_step_types.get(idx) == "thought" and turn_thought_buf:
                            thinking_summaries.append("".join(turn_thought_buf).strip())
                            turn_thought_buf = []

                    elif etype == "interaction.completed":
                        inter = getattr(event, "interaction", None)
                        if inter is not None:
                            turn_id = getattr(inter, "id", None) or turn_id
                            usage = getattr(inter, "usage", None)
                            if usage is not None:
                                t_tok = getattr(usage, "total_tokens", None)
                                if isinstance(t_tok, (int, float)):
                                    turn_tokens += int(t_tok)
                            out_txt = getattr(inter, "output_text", None)
                            if out_txt and str(out_txt).strip():
                                fallback_output_text = str(out_txt).strip()

                    elif etype == "error":
                        err = getattr(event, "error", None)
                        err_str = str(err)
                        stream_exc = RuntimeError(f"Gemini streaming error: {err_str}")
                        if "429" in err_str or "RESOURCE_EXHAUSTED" in err_str:
                            setattr(stream_exc, "status_code", 429)
                        elif any(tok in err_str for tok in ("UNAVAILABLE", "INTERNAL", "500", "502", "503", "504")):
                            setattr(stream_exc, "status_code", 503)
                        raise stream_exc

                if turn_thought_buf:
                    thinking_summaries.append("".join(turn_thought_buf).strip())

                total_tokens += turn_tokens

                if shield is not None and rehydrate_holdback:
                    emit("answer_delta", {"text": shield.rehydrate(rehydrate_holdback)})
                    rehydrate_holdback = ""

                if not turn_emitted_answer and not completed_fcs and fallback_output_text:
                    raw_markdown_parts.append(fallback_output_text)
                    hydrated_fb = shield.rehydrate(fallback_output_text) if shield is not None else fallback_output_text
                    emit("answer_delta", {"text": hydrated_fb})

                return turn_id, completed_fcs
            except Exception as exc:
                reason = _get_retryable_reason(exc)
                if attempt < max_retries and not turn_emitted_answer and reason is not None:
                    delay = base_delay * (2**attempt)
                    emit(
                        "status",
                        {
                            "message": f"Retrying ({attempt + 1}/{max_retries}) after {reason} in {delay:.0f}s…",
                            "model": model_name,
                            "retrying": True,
                        },
                    )
                    if delay > 0:
                        time.sleep(delay)
                    continue
                raise

        return None, []

    initial_prompt = _build_initial_prompt(target_type, target_id, artifact_type)
    if shield is not None:
        masked_prompt = shield.mask_text(initial_prompt)
        redacted_snapshots.append({"stage": "initial_prompt", "prompt_sent_to_gemini": masked_prompt})
        current_input: Any = masked_prompt
    else:
        current_input = initial_prompt
    _emit_dpdp()

    previous_id: Optional[str] = None
    pending_tool_results: Optional[list[dict[str, Any]]] = None
    max_turns = 6

    for turn in range(1, max_turns + 1):
        pending_tool_results = None
        turn_id, completed_fcs = _execute_turn(turn, current_input, previous_id, include_tools=True)
        if turn_id:
            previous_id = turn_id

        # If model requested local function calls, execute them and continue the loop
        if completed_fcs:
            function_results_input: list[dict[str, Any]] = []
            for fc in completed_fcs:
                emit("tool_call", {"id": fc["id"], "name": fc["name"], "arguments": fc["arguments"], "turn": turn})
                # Re-hydrate any tokenized arguments locally before querying deterministic stores.
                local_args = (
                    {k: (shield.rehydrate(v) if isinstance(v, str) else v) for k, v in fc["arguments"].items()}
                    if shield is not None
                    else fc["arguments"]
                )
                raw_res_obj = _execute_local_tool(fc["name"], local_args)
                outbound_res_obj = shield.mask_data(raw_res_obj) if shield is not None else raw_res_obj
                if shield is not None:
                    redacted_snapshots.append(_summarize_redacted_snapshot(fc["name"], outbound_res_obj))
                    _emit_dpdp()
                tool_trace.append(
                    {
                        "call_id": fc["id"],
                        "name": fc["name"],
                        "arguments": fc["arguments"],
                        "result_preview": json.dumps(outbound_res_obj)[:1000],
                    }
                )
                emit("tool_result", {"call_id": fc["id"], "name": fc["name"], "result": outbound_res_obj, "turn": turn})
                function_results_input.append(
                    {
                        "type": "function_result",
                        "name": fc["name"],
                        "call_id": fc["id"],
                        "result": [{"type": "text", "text": json.dumps(outbound_res_obj)}],
                    }
                )
            current_input = function_results_input
            pending_tool_results = function_results_input
            emit(
                "status",
                {
                    "message": f"Feeding {len(completed_fcs)} verified tool output(s) back to {model_name}…",
                    "model": model_name,
                },
            )
            continue

        # No further function calls — investigation complete
        break

    # Final no-tool synthesis fallback if max turns ended with empty markdown
    if not "".join(raw_markdown_parts).strip():
        emit("status", {"message": f"Synthesizing final deliverable with {model_name}…", "model": model_name})
        synth_prompt = (
            "Synthesize the complete, copy-ready Markdown work product now using ONLY the verified "
            "tool outputs and statutory citations already gathered. Do not call any tools."
        )
        synth_input: Any = (
            [
                *pending_tool_results,
                {"type": "user_input", "content": [{"type": "text", "text": synth_prompt}]},
            ]
            if pending_tool_results
            else synth_prompt
        )
        synth_turn_id, _ = _execute_turn(max_turns + 1, synth_input, previous_id, include_tools=False)
        if synth_turn_id:
            previous_id = synth_turn_id

    raw_final_md = "".join(raw_markdown_parts).strip()
    # Re-hydrate strictly in local server memory; token map is discarded when this function exits.
    final_md = shield.rehydrate(raw_final_md).strip() if shield is not None else raw_final_md
    dpdp_meta = shield.metadata() if shield is not None else {"masked_count": 0, "counts_by_type": {}}
    redacted_preview = json.dumps(redacted_snapshots, indent=2)[:4000] if shield is not None else ""

    active_pol = db.get_active_policy()
    resolution = AgentResolution(
        resolution_id=f"res_{uuid.uuid4().hex[:10]}",
        target_type=target_type,  # type: ignore[arg-type]
        target_id=target_id,
        artifact_type=artifact_type,  # type: ignore[arg-type]
        model_used=model_name,
        thinking_summaries=thinking_summaries,
        tool_trace=tool_trace,
        search_citations=search_citations,
        markdown_output=final_md,
        tokens_used=total_tokens,
        dpdp_shield_enabled=bool(dpdp_shield),
        pii_masked_count=int(dpdp_meta["masked_count"]),
        pii_counts_by_type=dict(dpdp_meta["counts_by_type"]),
        redacted_payload_preview=redacted_preview,
        policy_version_id=active_pol.version_id,
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    db.save_resolution(resolution)
    return resolution


async def stream_investigation(
    target_type: str,
    target_id: str,
    artifact_type: str = "auto",
    model_override: Optional[str] = None,
    dpdp_shield: bool = True,
) -> AsyncGenerator[dict[str, Any], None]:
    """Async SSE generator bridging the blocking SDK stream via an asyncio.Queue."""
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue[Optional[dict[str, Any]]] = asyncio.Queue()

    def _emit(event_name: str, data: dict[str, Any]) -> None:
        loop.call_soon_threadsafe(queue.put_nowait, {"event": event_name, "data": data})

    def _worker() -> None:
        try:
            resolution = _run_agent_stream_sync(
                target_type=target_type,
                target_id=target_id,
                artifact_type=artifact_type,
                emit=_emit,
                model_override=model_override,
                dpdp_shield=dpdp_shield,
            )
            _emit("complete", resolution.model_dump())
        except Exception as exc:
            _emit("error", {"message": str(exc)})
        finally:
            loop.call_soon_threadsafe(queue.put_nowait, None)

    ctx = contextvars.copy_context()
    threading.Thread(target=ctx.run, args=(_worker,), daemon=True).start()

    while True:
        item = await queue.get()
        if item is None:
            break
        yield item


async def run_investigation(
    target_type: str,
    target_id: str,
    artifact_type: str = "auto",
    model_override: Optional[str] = None,
    dpdp_shield: bool = True,
) -> AgentResolution:
    """Non-streaming helper returning the saved AgentResolution."""
    last_complete: Optional[dict[str, Any]] = None
    async for ev in stream_investigation(
        target_type, target_id, artifact_type, model_override, dpdp_shield=dpdp_shield
    ):
        if ev["event"] == "error":
            raise RuntimeError(ev["data"].get("message", "Investigation failed"))
        if ev["event"] == "complete":
            last_complete = ev["data"]
    if not last_complete:
        raise RuntimeError("Investigation ended without a complete event.")
    return AgentResolution.model_validate(last_complete)
