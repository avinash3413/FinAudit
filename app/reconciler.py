"""Deterministic 4-bucket Purchase Register vs GSTR-2B reconciliation engine."""

from __future__ import annotations

import csv
import io
import json
import re
import uuid
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any, Literal, Optional

from app import db
from app.config import GSTR2B_JSON_PATH, PR_CSV_PATH
from app.models import PolicyParameters, ReconciliationReport, ReconciliationRow
from app.verifier import evaluate_bitemporal_slab, normalize_hsn_digits, verify_gstin_checksum

TWO_PLACES = Decimal("0.01")
ROUNDING_TOLERANCE = Decimal("1.00")


def _dec(val: Any) -> Decimal:
    if val is None:
        return Decimal("0.00")
    s = str(val).strip()
    if not s:
        return Decimal("0.00")
    cleaned = s.replace(",", "").replace("₹", "").replace("INR", "").strip()
    if not cleaned or cleaned.upper() in ("NA", "N/A", "NULL", "NONE", "-"):
        return Decimal("0.00")
    try:
        return Decimal(cleaned).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
    except InvalidOperation as exc:
        raise ValueError(f"Invalid numeric value in reconciliation dataset: {val!r}") from exc


def _parse_opt_int(val: Any) -> Optional[int]:
    if val is None:
        return None
    s = str(val).strip()
    if not s or s.upper() in ("NA", "N/A", "NULL", "NONE", "-"):
        return None
    try:
        return int(Decimal(s.replace(",", "")))
    except (InvalidOperation, ValueError) as exc:
        raise ValueError(f"Invalid integer value in reconciliation dataset: {val!r}") from exc


def _sanitize_csv_cell(val: Any) -> Any:
    if not isinstance(val, str) or not val:
        return val
    if val[0] in ("=", "+", "@") or (val[0] == "-" and not re.match(r"^-\d+(\.\d+)?$", val)):
        return "'" + val
    return val


def normalize_invoice_no(inv_no: str) -> str:
    """Normalize Indian B2B invoice numbers for fuzzy-safe Bucket 2 matching.

    Examples:
      - 'INV/26/411'   & 'INV-2026-411' -> '411' (or canonical suffix)
      - '0089'         & '89'           -> '89'
      - 'FY26-27/104'  & '104'          -> '104'
    Matched ONLY within the same (supplier_gstin, doc_type).
    """
    s = (inv_no or "").strip().upper()
    if not s:
        return ""
    # Remove FY prefixes like FY26-27/, FY2026-27/, 26-27/, 2026-27/
    s = re.sub(r"^(FY\s*)?20?\d{2}[-/]\d{2,4}[-/_]?", "", s)
    # Remove standalone separators & split into tokens
    tokens = [t for t in re.split(r"[/\-_\s]+", s) if t]
    # Drop pure prefix/year tokens before the final numeric serial
    noise = {"INV", "INVOICE", "BILL", "TAX", "FY", "2024", "2025", "2026", "2027", "24", "25", "26", "27"}
    filtered = [t for t in tokens if t not in noise]
    if not filtered:
        filtered = tokens
    # If final token is numeric, strip leading zeros to normalize '0089' == '89'
    last = filtered[-1]
    if last.isdigit():
        return str(int(last))
    return "".join(filtered)


def _tax_heads(row: dict[str, Any]) -> tuple[Decimal, Decimal, Decimal, Decimal]:
    cgst = _dec(row.get("cgst"))
    sgst = _dec(row.get("sgst"))
    igst = _dec(row.get("igst"))
    return cgst, sgst, igst, (cgst + sgst + igst)


def _heads_match(pr: dict[str, Any], g2b: dict[str, Any]) -> bool:
    pr_c, pr_s, pr_i, _ = _tax_heads(pr)
    g_c, g_s, g_i, _ = _tax_heads(g2b)
    pr_intra = (pr_c > 0 or pr_s > 0) and pr_i == 0
    g_intra = (g_c > 0 or g_s > 0) and g_i == 0
    pr_inter = pr_i > 0 and pr_c == 0 and pr_s == 0
    g_inter = g_i > 0 and g_c == 0 and g_s == 0
    return (pr_intra and g_intra) or (pr_inter and g_inter) or (pr_c == g_c and pr_s == g_s and pr_i == g_i)


def _legacy_slab_watch_flag(
    row: dict[str, Any],
    total_tax: Decimal,
    policy: Optional[PolicyParameters] = None,
) -> str | None:
    """Return a GST 2.0 / HSN override watch flag when a row uses an invalid rate for its invoice date."""
    raw_rate = row.get("gst_rate")
    if raw_rate not in (None, ""):
        try:
            rate = float(raw_rate)
        except (TypeError, ValueError):
            return None
    else:
        taxable = _dec(row.get("taxable_value"))
        if taxable <= Decimal("0.00") or total_tax <= Decimal("0.00"):
            return None
        rate = float((total_tax / taxable * Decimal("100")).quantize(TWO_PLACES, rounding=ROUND_HALF_UP))

    raw_date = str(row.get("invoice_date", "")).strip()[:10]
    if not raw_date:
        return None
    try:
        inv_date = date.fromisoformat(raw_date)
    except ValueError:
        return None

    hsn_code = normalize_hsn_digits(str(row.get("hsn_code", "")))
    slab = evaluate_bitemporal_slab(rate, inv_date, hsn_code=hsn_code or None, policy=policy)
    if slab["is_valid"]:
        return None

    rounded = round(rate, 2)
    rate_lbl = int(rounded) if float(rounded).is_integer() else rounded
    if slab.get("code") == "HSN_RATE_OVERRIDE_MISMATCH" and hsn_code:
        return f"HSN_{hsn_code}_RATE_{rate_lbl}PCT_WATCH"
    return f"GST2_LEGACY_{rate_lbl}PCT_WATCH"


def _load_pr_rows(csv_text: str) -> list[dict[str, Any]]:
    reader = csv.DictReader(io.StringIO(csv_text.lstrip("\ufeff")))
    return [dict(r) for r in reader if any(str(v or "").strip() for v in r.values())]


def _normalize_gstn_invoice_date(raw: Any) -> str:
    s = str(raw or "").strip()
    if not s:
        return ""
    for fmt in ("%d-%m-%Y", "%d/%m/%Y", "%Y-%m-%d", "%Y/%m/%d"):
        try:
            return datetime.strptime(s[:10], fmt).date().isoformat()
        except ValueError:
            continue
    return s


def _gstn_invoice_tax_heads(inv: dict[str, Any]) -> tuple[float, float, float, float]:
    txval = inv.get("txval")
    igst = inv.get("igst", inv.get("iamt"))
    cgst = inv.get("cgst", inv.get("camt"))
    sgst = inv.get("sgst", inv.get("samt"))
    items = inv.get("itms")
    if (txval in (None, "") or (igst in (None, "") and cgst in (None, "") and sgst in (None, ""))) and isinstance(items, list):
        tx_sum = Decimal("0.00")
        i_sum = Decimal("0.00")
        c_sum = Decimal("0.00")
        s_sum = Decimal("0.00")
        for item in items:
            det = item.get("itm_det") if isinstance(item, dict) else None
            if not isinstance(det, dict):
                continue
            tx_sum += _dec(det.get("txval"))
            i_sum += _dec(det.get("iamt", det.get("igst")))
            c_sum += _dec(det.get("camt", det.get("cgst")))
            s_sum += _dec(det.get("samt", det.get("sgst")))
        txval = float(tx_sum) if txval in (None, "") else txval
        igst = float(i_sum) if igst in (None, "") else igst
        cgst = float(c_sum) if cgst in (None, "") else cgst
        sgst = float(s_sum) if sgst in (None, "") else sgst
    return float(_dec(txval)), float(_dec(cgst)), float(_dec(sgst)), float(_dec(igst))


def normalize_gstr2b_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Accept simplified FinAudit GSTR-2B JSON or official GSTN `data.docdata.b2b` portal JSON."""
    if not isinstance(payload, dict):
        raise ValueError("GSTR-2B JSON must be a JSON object.")
    if isinstance(payload.get("records"), list):
        return payload

    data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
    docdata = data.get("docdata") if isinstance(data, dict) else None
    if not isinstance(docdata, dict) or not isinstance(docdata.get("b2b"), list):
        raise ValueError(
            "GSTR-2B JSON must contain a simplified 'records' list or official GSTN data.docdata.b2b invoices."
        )

    records: list[dict[str, Any]] = []
    for supplier in docdata.get("b2b") or []:
        if not isinstance(supplier, dict):
            continue
        ctin = str(supplier.get("ctin") or "").strip().upper()
        trade_name = str(supplier.get("trdnm") or supplier.get("trade_name") or "").strip()
        for inv in supplier.get("inv") or []:
            if not isinstance(inv, dict):
                continue
            txval, cgst, sgst, igst = _gstn_invoice_tax_heads(inv)
            itc_flag = str(inv.get("itcavl") or inv.get("itc_available") or "Y").strip().upper()
            records.append(
                {
                    "supplier_gstin": ctin,
                    "supplier_name": trade_name,
                    "doc_type": str(inv.get("typ") or inv.get("doc_type") or "INV").strip().upper() or "INV",
                    "invoice_no": str(inv.get("inum") or inv.get("invoice_no") or "").strip(),
                    "invoice_date": _normalize_gstn_invoice_date(inv.get("idt") or inv.get("invoice_date")),
                    "taxable_value": txval,
                    "cgst": cgst,
                    "sgst": sgst,
                    "igst": igst,
                    "total_value": float(_dec(inv.get("val", inv.get("total_value")))),
                    "hsn_code": str(inv.get("hsn_code") or "").strip(),
                    "itc_available": itc_flag not in {"N", "NO", "FALSE", "0"},
                    "ims_status": str(inv.get("ims_status") or "").strip(),
                    "ims_pending_periods": inv.get("ims_pending_periods") or 0,
                }
            )
    return {
        "gstin": str((data or {}).get("gstin") or payload.get("gstin") or "").strip(),
        "return_period": str((data or {}).get("rtnprd") or payload.get("return_period") or "").strip(),
        "records": records,
        "schema": "gstn_official",
    }


def reconcile_datasets(
    pr_csv_text: str,
    gstr2b_json_text: str,
    policy: Optional[PolicyParameters] = None,
    policy_version_id: str = "v1.0",
) -> ReconciliationReport:
    """Reconcile Purchase Register CSV against GSTR-2B JSON into 4 buckets + RCM track."""
    pol = policy or PolicyParameters()
    rounding_tol = _dec(pol.drc01c.rounding_tolerance)
    rule37_days = int(pol.rule37_unpaid_days)
    drc_pct_threshold = _dec(pol.drc01c.variance_pct)
    drc_amt_threshold = _dec(pol.drc01c.variance_amount)

    pr_raw = _load_pr_rows(pr_csv_text)
    g2b_payload = normalize_gstr2b_payload(json.loads(gstr2b_json_text.lstrip("\ufeff")))
    raw_records = g2b_payload.get("records", [])
    if not isinstance(raw_records, list):
        raise ValueError("GSTR-2B JSON 'records' field must be a list.")
    g2b_records: list[dict[str, Any]] = [r for r in raw_records if isinstance(r, dict)]

    rows: list[ReconciliationRow] = []
    matched_g2b_indices: set[int] = set()

    # Step 0: Exclude RCM rows from supplier-filing reconciliation (claimed via Table 4(A)(3) self-invoice)
    pr_forward: list[dict[str, Any]] = []
    rcm_table_4a3_tax = Decimal("0.00")

    for pr in pr_raw:
        rcm_flag = str(pr.get("rcm_applicable", "N")).strip().upper()
        if rcm_flag in ("Y", "YES", "TRUE", "1"):
            pr_c, pr_s, pr_i, pr_tot = _tax_heads(pr)
            rcm_table_4a3_tax += pr_tot
            sup_gstin_rcm = str(pr.get("supplier_gstin", "UNREGISTERED")).strip()
            hsn_rcm = normalize_hsn_digits(str(pr.get("hsn_code", "")))
            is_import_rcm = (
                pr_i > Decimal("0.00")
                and sup_gstin_rcm.upper() in ("", "UNREGISTERED", "N/A", "NONE", "NULL")
                and not hsn_rcm.startswith(("9965", "9967"))
            )
            rcm_itc_table = "Table 4(A)(2) (Import of Services)" if is_import_rcm else "Table 4(A)(3)"
            rows.append(
                ReconciliationRow(
                    bucket="RCM_EXCLUDED",
                    supplier_gstin=sup_gstin_rcm,
                    supplier_name=str(pr.get("supplier_name", "")).strip(),
                    doc_type=str(pr.get("doc_type", "INV")).strip().upper(),
                    pr_invoice_no=str(pr.get("invoice_no", "")).strip(),
                    gstr2b_invoice_no=None,
                    invoice_date=str(pr.get("invoice_date", "")).strip(),
                    hsn_code=str(pr.get("hsn_code", "")).strip(),
                    pr_taxable=float(_dec(pr.get("taxable_value"))),
                    pr_cgst=float(pr_c),
                    pr_sgst=float(pr_s),
                    pr_igst=float(pr_i),
                    pr_total_tax=float(pr_tot),
                    tax_variance=0.0,
                    itc_impact=float(pr_tot),
                    flags=["RCM_TABLE_4A3_SELF_INVOICE", "EXCLUDED_FROM_BUCKET_3"],
                    note=f"Excluded from supplier non-filing Bucket 3: RCM ITC claimed via self-invoice under GSTR-3B {rcm_itc_table} after Cash Ledger payment.",
                    days_unpaid=_parse_opt_int(pr.get("days_unpaid")),
                )
            )
        else:
            pr_forward.append(pr)

    # Index GSTR-2B by (supplier_gstin, doc_type, exact_inv) and normalized key
    exact_idx: dict[tuple[str, str, str], int] = {}
    norm_idx: dict[tuple[str, str, str], list[int]] = {}
    for i, rec in enumerate(g2b_records):
        gstin = str(rec.get("supplier_gstin", "")).strip().upper()
        dtype = str(rec.get("doc_type", "INV")).strip().upper()
        inv = str(rec.get("invoice_no", "")).strip().upper()
        exact_idx[(gstin, dtype, inv)] = i
        norm_idx.setdefault((gstin, dtype, normalize_invoice_no(inv)), []).append(i)

    # Reconcile forward-charge PR rows
    total_pr_itc = Decimal("0.00")
    total_2b_itc = Decimal("0.00")
    itc_at_risk_bucket3 = Decimal("0.00")
    blocked_itc_sec17_5 = Decimal("0.00")

    for pr in pr_forward:
        gstin = str(pr.get("supplier_gstin", "")).strip().upper()
        dtype = str(pr.get("doc_type", "INV")).strip().upper()
        inv = str(pr.get("invoice_no", "")).strip()
        inv_key = inv.upper()
        sign = Decimal("-1") if dtype == "CN" else Decimal("1")

        pr_c, pr_s, pr_i, pr_tot = _tax_heads(pr)
        total_pr_itc += sign * pr_tot
        days_unpaid = _parse_opt_int(pr.get("days_unpaid"))

        match_i: int | None = None
        match_mode = ""

        # Exact match first
        exact_key = (gstin, dtype, inv_key)
        if exact_key in exact_idx and exact_idx[exact_key] not in matched_g2b_indices:
            match_i = exact_idx[exact_key]
            match_mode = "EXACT"
        else:
            # Normalized match within same (gstin, doc_type)
            norm_key = (gstin, dtype, normalize_invoice_no(inv_key))
            candidates = [idx for idx in norm_idx.get(norm_key, []) if idx not in matched_g2b_indices]
            if candidates:
                match_i = candidates[0]
                match_mode = "NORMALIZED"

        if match_i is not None:
            matched_g2b_indices.add(match_i)
            g2b = g2b_records[match_i]
            g_c, g_s, g_i, g_tot = _tax_heads(g2b)
            var = (pr_tot - g_tot).quantize(TWO_PLACES)
            abs_var = abs(var)
            ims_status = str(g2b.get("ims_status", "")).upper()
            ims_pending_periods = _parse_opt_int(g2b.get("ims_pending_periods")) or 0
            heads_ok = _heads_match(pr, g2b)
            itc_avail = bool(g2b.get("itc_available", True))

            flags: list[str] = []
            if not heads_ok:
                flags.append("TAX_HEAD_MISMATCH")
            if ims_status == "PENDING" and ims_pending_periods >= 1:
                flags.append("IMS_PENDING_CN_WARNING" if dtype == "CN" else "IMS_PENDING_WARNING")
            if not itc_avail:
                flags.append("SEC_17_5_BLOCKED_CREDIT")
            if abs_var > Decimal("0.00") and abs_var <= rounding_tol:
                flags.append("ROUNDING_TOLERANCE_OK")
            slab_flag = _legacy_slab_watch_flag(pr, pr_tot, policy=pol)
            if slab_flag:
                flags.append(slab_flag)

            # Classify into Bucket 4 if compliance/head/IMS issue or tax diff > rounding_tol
            if (not heads_ok) or (not itc_avail) or (ims_status == "PENDING" and ims_pending_periods >= 1) or abs_var > rounding_tol:
                note_parts = []
                if not heads_ok:
                    note_parts.append("Tax-head mismatch (PR IGST vs 2B CGST+SGST)")
                if ims_status == "PENDING":
                    note_parts.append(f"IMS Pending for {ims_pending_periods} period(s)")
                if g2b.get("compliance_note"):
                    note_parts.append(str(g2b["compliance_note"]))
                rows.append(
                    ReconciliationRow(
                        bucket="BUCKET_4_COMPLIANCE",
                        supplier_gstin=gstin,
                        supplier_name=str(pr.get("supplier_name", "")).strip(),
                        doc_type=dtype,
                        pr_invoice_no=inv,
                        gstr2b_invoice_no=str(g2b.get("invoice_no", "")).strip(),
                        invoice_date=str(pr.get("invoice_date", "")).strip(),
                        hsn_code=str(pr.get("hsn_code", "")).strip(),
                        pr_taxable=float(_dec(pr.get("taxable_value"))),
                        pr_cgst=float(pr_c),
                        pr_sgst=float(pr_s),
                        pr_igst=float(pr_i),
                        pr_total_tax=float(pr_tot),
                        g2b_taxable=float(_dec(g2b.get("taxable_value"))),
                        g2b_cgst=float(g_c),
                        g2b_sgst=float(g_s),
                        g2b_igst=float(g_i),
                        g2b_total_tax=float(g_tot),
                        tax_variance=float(var),
                        itc_impact=float(pr_tot),
                        flags=flags,
                        note="; ".join(note_parts) or "Compliance/tax-head mismatch requiring review.",
                        days_unpaid=days_unpaid,
                        ims_status=ims_status,
                        ims_pending_periods=ims_pending_periods,
                    )
                )
            elif match_mode == "EXACT":
                rows.append(
                    ReconciliationRow(
                        bucket="BUCKET_1_EXACT",
                        supplier_gstin=gstin,
                        supplier_name=str(pr.get("supplier_name", "")).strip(),
                        doc_type=dtype,
                        pr_invoice_no=inv,
                        gstr2b_invoice_no=str(g2b.get("invoice_no", "")).strip(),
                        invoice_date=str(pr.get("invoice_date", "")).strip(),
                        hsn_code=str(pr.get("hsn_code", "")).strip(),
                        pr_taxable=float(_dec(pr.get("taxable_value"))),
                        pr_cgst=float(pr_c),
                        pr_sgst=float(pr_s),
                        pr_igst=float(pr_i),
                        pr_total_tax=float(pr_tot),
                        g2b_taxable=float(_dec(g2b.get("taxable_value"))),
                        g2b_cgst=float(g_c),
                        g2b_sgst=float(g_s),
                        g2b_igst=float(g_i),
                        g2b_total_tax=float(g_tot),
                        tax_variance=float(var),
                        itc_impact=0.0,
                        flags=flags,
                        note=(
                            f"Exact match within ₹{rounding_tol} rounding tolerance (Δ = ₹{var:+.2f})."
                            if abs_var > 0
                            else "Exact match on GSTIN, invoice no., tax head & amount."
                        ),
                        days_unpaid=days_unpaid,
                        ims_status=ims_status,
                        ims_pending_periods=ims_pending_periods,
                    )
                )
            else:
                flags.append("NORMALIZED_INV_NO_MATCH")
                rows.append(
                    ReconciliationRow(
                        bucket="BUCKET_2_NORMALIZED",
                        supplier_gstin=gstin,
                        supplier_name=str(pr.get("supplier_name", "")).strip(),
                        doc_type=dtype,
                        pr_invoice_no=inv,
                        gstr2b_invoice_no=str(g2b.get("invoice_no", "")).strip(),
                        invoice_date=str(pr.get("invoice_date", "")).strip(),
                        hsn_code=str(pr.get("hsn_code", "")).strip(),
                        pr_taxable=float(_dec(pr.get("taxable_value"))),
                        pr_cgst=float(pr_c),
                        pr_sgst=float(pr_s),
                        pr_igst=float(pr_i),
                        pr_total_tax=float(pr_tot),
                        g2b_taxable=float(_dec(g2b.get("taxable_value"))),
                        g2b_cgst=float(g_c),
                        g2b_sgst=float(g_s),
                        g2b_igst=float(g_i),
                        g2b_total_tax=float(g_tot),
                        tax_variance=float(var),
                        itc_impact=0.0,
                        flags=flags,
                        note=f"Matched via normalized invoice key '{normalize_invoice_no(inv)}' ('{inv}' ↔ '{g2b.get('invoice_no')}').",
                        days_unpaid=days_unpaid,
                        ims_status=ims_status,
                        ims_pending_periods=ims_pending_periods,
                    )
                )
        else:
            # Bucket 3: Missing in GSTR-2B (non-RCM PR row)
            flags = ["MISSING_IN_GSTR2B"]
            slab_flag = _legacy_slab_watch_flag(pr, pr_tot, policy=pol)
            if slab_flag:
                flags.append(slab_flag)
            if gstin in ("", "UNREGISTERED", "NONE", "NULL") and pr_tot > Decimal("0.00"):
                flags.append("UNREGISTERED_ILLEGAL_TAX_SEC32")
                note_parts = ["Unregistered supplier cannot file GSTR-1; GST charged without GSTIN is ineligible u/s 32 & 16(2)(a)."]
            else:
                note_parts = ["Supplier has not filed/reported invoice in GSTR-1 / GSTR-2B."]
                if gstin and not verify_gstin_checksum(gstin)[0]:
                    flags.append("SUPPLIER_GSTIN_CHECKSUM_FAIL")
                    note_parts.insert(0, "Corrupted supplier GSTIN failed Mod-36 checksum.")
            if days_unpaid is not None and days_unpaid > rule37_days:
                flags.append("RULE_37_180DAY_REVERSAL")
                note_parts.append(f"Unpaid for {days_unpaid} days (>{rule37_days} days) — Rule 37 ITC reversal + Sec 50 interest risk.")
            signed_pr_tax = sign * pr_tot
            b3_risk = max(Decimal("0.00"), signed_pr_tax)
            itc_at_risk_bucket3 += b3_risk
            rows.append(
                ReconciliationRow(
                    bucket="BUCKET_3_MISSING_IN_2B",
                    supplier_gstin=gstin,
                    supplier_name=str(pr.get("supplier_name", "")).strip(),
                    doc_type=dtype,
                    pr_invoice_no=inv,
                    gstr2b_invoice_no=None,
                    invoice_date=str(pr.get("invoice_date", "")).strip(),
                    hsn_code=str(pr.get("hsn_code", "")).strip(),
                    pr_taxable=float(_dec(pr.get("taxable_value"))),
                    pr_cgst=float(pr_c),
                    pr_sgst=float(pr_s),
                    pr_igst=float(pr_i),
                    pr_total_tax=float(pr_tot),
                    tax_variance=float(signed_pr_tax),
                    itc_impact=float(b3_risk),
                    flags=flags,
                    note=" ".join(note_parts),
                    days_unpaid=days_unpaid,
                )
            )

    # Unmatched GSTR-2B rows (Bucket 4: Sec 17(5) blocked credit / excess in 2B)
    for i, g2b in enumerate(g2b_records):
        g_c, g_s, g_i, g_tot = _tax_heads(g2b)
        dtype = str(g2b.get("doc_type", "INV")).strip().upper()
        sign = Decimal("-1") if dtype == "CN" else Decimal("1")
        itc_avail = bool(g2b.get("itc_available", True))
        if itc_avail:
            total_2b_itc += sign * g_tot
        else:
            blocked_itc_sec17_5 += g_tot

        if i in matched_g2b_indices:
            continue

        flags = ["UNBOOKED_IN_PR"]
        if not itc_avail:
            flags.append("SEC_17_5_BLOCKED_CREDIT")
        rows.append(
            ReconciliationRow(
                bucket="BUCKET_4_COMPLIANCE",
                supplier_gstin=str(g2b.get("supplier_gstin", "")).strip().upper(),
                supplier_name=str(g2b.get("supplier_name", "")).strip(),
                doc_type=dtype,
                pr_invoice_no=None,
                gstr2b_invoice_no=str(g2b.get("invoice_no", "")).strip(),
                invoice_date=str(g2b.get("invoice_date", "")).strip(),
                hsn_code=str(g2b.get("hsn_code", "")).strip(),
                g2b_taxable=float(_dec(g2b.get("taxable_value"))),
                g2b_cgst=float(g_c),
                g2b_sgst=float(g_s),
                g2b_igst=float(g_i),
                g2b_total_tax=float(g_tot),
                tax_variance=float(-g_tot),
                itc_impact=float(g_tot if not itc_avail else Decimal("0.00")),
                flags=flags,
                note=str(g2b.get("ineligible_reason") or "Present in GSTR-2B but not booked in Purchase Register."),
                ims_status=str(g2b.get("ims_status", "")).upper(),
                ims_pending_periods=_parse_opt_int(g2b.get("ims_pending_periods")) or 0,
            )
        )

    bucket_counts = {
        "bucket_1_exact_match": sum(1 for r in rows if r.bucket == "BUCKET_1_EXACT"),
        "bucket_2_normalized_match": sum(1 for r in rows if r.bucket == "BUCKET_2_NORMALIZED"),
        "bucket_3_timing_mismatch_missing_in_2b": sum(1 for r in rows if r.bucket == "BUCKET_3_MISSING_IN_2B"),
        "bucket_4_excess_2b_or_head_or_compliance": sum(1 for r in rows if r.bucket == "BUCKET_4_COMPLIANCE"),
        "rcm_self_invoice_excluded": sum(1 for r in rows if r.bucket == "RCM_EXCLUDED"),
    }

    variance_amt = (total_pr_itc - total_2b_itc).quantize(TWO_PLACES)
    if total_2b_itc > 0:
        variance_pct = (variance_amt / total_2b_itc * Decimal("100")).quantize(TWO_PLACES)
    elif variance_amt > 0:
        variance_pct = Decimal("100.00")
    else:
        variance_pct = Decimal("0.00")
    # Rule 88D / Form DRC-01C threshold from active policy
    drc01c_triggered = variance_amt > 0 and (
        total_2b_itc <= 0 or variance_pct > drc_pct_threshold or variance_amt > drc_amt_threshold
    )

    return ReconciliationReport(
        run_id=f"recon_{uuid.uuid4().hex[:10]}",
        return_period=str(g2b_payload.get("return_period", "112026")),
        buyer_gstin=str(g2b_payload.get("gstin", "27AAACC1206D1ZG")),
        pr_row_count=len(pr_raw),
        gstr2b_row_count=len(g2b_records),
        bucket_counts=bucket_counts,
        total_pr_itc=float(total_pr_itc),
        total_2b_itc=float(total_2b_itc),
        itc_at_risk_bucket3=float(itc_at_risk_bucket3),
        blocked_itc_sec17_5=float(blocked_itc_sec17_5),
        rcm_table_4a3_tax=float(rcm_table_4a3_tax),
        drc01c_variance_amount=float(variance_amt),
        drc01c_variance_pct=float(variance_pct),
        drc01c_triggered=drc01c_triggered,
        drc01c_reply_deadline_days=7,
        policy_version_id=policy_version_id,
        rows=rows,
        created_at=datetime.now(timezone.utc).isoformat(),
    )


def get_active_recon_inputs() -> tuple[Literal["sample", "custom"], str, str, str, str]:
    """Return (source_mode, pr_csv_text, gstr2b_json_text, pr_filename, gstr2b_filename)."""
    custom = db.get_active_recon_dataset()
    if custom is not None:
        return (
            "custom",
            custom["pr_csv_text"],
            custom["gstr2b_json_text"],
            custom["pr_filename"],
            custom["gstr2b_filename"],
        )
    pr_text = Path(PR_CSV_PATH).read_text(encoding="utf-8")
    g2b_text = Path(GSTR2B_JSON_PATH).read_text(encoding="utf-8")
    return ("sample", pr_text, g2b_text, "purchase_register.csv", "gstr2b.json")


def reconcile_active_dataset(
    policy: Optional[PolicyParameters] = None,
    policy_version_id: str = "v1.0",
) -> ReconciliationReport:
    """Reconcile the currently active dataset (uploaded custom PR/2B or bundled sample files)."""
    source_mode, pr_text, g2b_text, pr_fn, g2b_fn = get_active_recon_inputs()
    report = reconcile_datasets(pr_text, g2b_text, policy=policy, policy_version_id=policy_version_id)
    report.dataset_source = source_mode
    report.pr_filename = pr_fn
    report.gstr2b_filename = g2b_fn
    return report


def reconcile_demo(
    policy: Optional[PolicyParameters] = None,
    policy_version_id: str = "v1.0",
) -> ReconciliationReport:
    """Run deterministic reconciliation on the bundled demo_data files."""
    pr_text = Path(PR_CSV_PATH).read_text(encoding="utf-8")
    g2b_text = Path(GSTR2B_JSON_PATH).read_text(encoding="utf-8")
    report = reconcile_datasets(pr_text, g2b_text, policy=policy, policy_version_id=policy_version_id)
    report.dataset_source = "sample"
    report.pr_filename = "purchase_register.csv"
    report.gstr2b_filename = "gstr2b.json"
    return report


def sync_audited_invoices_into_reconciliation(
    policy: Optional[PolicyParameters] = None,
    policy_version_id: str = "v1.0",
    actor_role: str = "junior_associate",
    approver_name: str = "Junior Associate (Draft)",
    policy_sha256: str = "",
) -> tuple[ReconciliationReport, int, int]:
    """Append eligible audited Tab 1 invoices missing from the active PR CSV; quarantine BLOCK invoices."""
    source_mode, pr_text, g2b_text, pr_fn, g2b_fn = get_active_recon_inputs()
    reader = csv.DictReader(io.StringIO(pr_text.lstrip("\ufeff")))
    fieldnames = list(reader.fieldnames or [
        "supplier_gstin", "supplier_name", "doc_type", "invoice_no", "invoice_date",
        "taxable_value", "cgst", "sgst", "igst", "total_value", "hsn_code",
        "category", "days_unpaid", "rcm_applicable",
    ])
    existing_rows = [dict(r) for r in reader if any(str(v or "").strip() for v in r.values())]
    existing_keys: set[tuple[str, str]] = {
        (
            str(r.get("supplier_gstin", "UNREGISTERED")).strip().upper(),
            normalize_invoice_no(str(r.get("invoice_no", ""))),
        )
        for r in existing_rows
    }

    added = 0
    quarantined_blocked = 0
    for audit in db.list_audits(latest_per_filename=True):
        ex = audit.extraction
        v = audit.verification
        inv_no = (ex.invoice_no or "").strip()
        if (not ex.is_tax_invoice) or ("INVALID_TAX_DOCUMENT" in v.compliance_codes) or not inv_no:
            continue
        sup_gstin = (ex.supplier_gstin or "UNREGISTERED").strip().upper()
        key = (sup_gstin, normalize_invoice_no(inv_no))
        if key in existing_keys:
            continue
        if v.decision == "BLOCK":
            quarantined_blocked += 1
            continue
        existing_keys.add(key)

        is_rcm = v.rcm_cash_liability > 0 or ex.rcm_applicable
        cgst_val = float(ex.cgst)
        sgst_val = float(ex.sgst)
        igst_val = float(ex.igst)
        if is_rcm and (cgst_val + sgst_val + igst_val) == 0.0 and v.rcm_cash_liability > 0:
            if (ex.supplier_country or "IN").upper() != "IN":
                igst_val = float(v.rcm_cash_liability)
            else:
                cgst_val = round(float(v.rcm_cash_liability) / 2.0, 2)
                sgst_val = round(float(v.rcm_cash_liability) - cgst_val, 2)

        existing_rows.append({
            "supplier_gstin": _sanitize_csv_cell(sup_gstin),
            "supplier_name": _sanitize_csv_cell(ex.supplier_name or "Audited Vendor"),
            "doc_type": _sanitize_csv_cell((ex.doc_type or "INV").strip().upper()),
            "invoice_no": _sanitize_csv_cell(inv_no),
            "invoice_date": _sanitize_csv_cell(ex.invoice_date or ""),
            "taxable_value": f"{float(ex.taxable_value):.2f}",
            "cgst": f"{cgst_val:.2f}",
            "sgst": f"{sgst_val:.2f}",
            "igst": f"{igst_val:.2f}",
            "total_value": f"{float(ex.total_value):.2f}",
            "hsn_code": _sanitize_csv_cell(normalize_hsn_digits(ex.hsn_code)),
            "category": "tab1_synced_audit",
            "days_unpaid": "",
            "rcm_applicable": "Y" if is_rcm else "N",
        })
        added += 1

    if added > 0:
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(existing_rows)
        new_pr_text = buf.getvalue()
        next_pr_fn = "synced_with_tab1_audits.csv"
        db.save_active_recon_dataset(new_pr_text, g2b_text, pr_filename=next_pr_fn, gstr2b_filename=g2b_fn)
        pr_text = new_pr_text
        pr_fn = next_pr_fn
        source_mode = "custom"

    report = reconcile_datasets(pr_text, g2b_text, policy=policy, policy_version_id=policy_version_id)
    report.dataset_source = source_mode
    report.pr_filename = pr_fn
    report.gstr2b_filename = g2b_fn
    report.actor_role = actor_role
    report.approver_name = approver_name
    report.policy_sha256 = policy_sha256
    db.save_reconciliation(report)
    return report, added, quarantined_blocked
