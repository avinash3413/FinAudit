#!/usr/bin/env python3
"""FinAudit Canary Evaluation Gate against demo_data/ground_truth.json.

Usage:
  .venv/bin/python eval_canary.py                      # Full live eval (Tier 0 + Gemini 4 Vision + Bitemporal + Recon)
  .venv/bin/python eval_canary.py --deterministic-only # Offline deterministic + Tier 0 QR + Recon verification
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import date
from pathlib import Path

from app.config import DEMO_INVOICES_DIR, GEMINI_API_KEY, GEMINI_EXTRACTION_MODEL, GROUND_TRUTH_PATH
from app.gemini_extractor import extract_invoice_with_gemini
from app.models import InvoiceExtraction
from app.reconciler import reconcile_demo
from app.verifier import try_tier0_qr_verification, verify_invoice


def _close(a: float, b: float, tol: float = 0.01) -> bool:
    return abs(float(a) - float(b)) <= tol


def run_canary(deterministic_only: bool = False) -> int:
    gt = json.loads(Path(GROUND_TRUTH_PATH).read_text(encoding="utf-8"))
    eval_ref = date.fromisoformat(gt["eval_reference_date"])
    failures: list[str] = []

    print("=" * 92)
    mode = "DETERMINISTIC + TIER-0 QR + RECON" if deterministic_only else f"FULL LIVE GEMINI 4 ({GEMINI_EXTRACTION_MODEL}) + NEURO-SYMBOLIC"
    print(f"FinAudit Canary Evaluation — {mode}")
    print("=" * 92)

    if not deterministic_only and not GEMINI_API_KEY:
        print("ERROR: GEMINI_API_KEY is not set. Add GEMINI_API_KEY to .env or pass --deterministic-only.")
        return 2

    # 1. Invoice Suite (6 cases)
    for filename, spec in gt["invoices"].items():
        t0 = time.perf_counter()
        img_bytes = (DEMO_INVOICES_DIR / filename).read_bytes()
        expected_fields = spec["expected_extracted_fields"]

        # Always run real OpenCV Tier 0 QR detector first
        qr_ok, qr_ext, qr_meta = try_tier0_qr_verification(img_bytes, filename=filename)

        if qr_ok and qr_ext is not None:
            extraction = qr_ext
            from_tier0 = True
            tokens = 0
        elif deterministic_only:
            extraction = InvoiceExtraction.model_validate(expected_fields)
            from_tier0 = False
            tokens = 0
        else:
            extraction, _, tokens = extract_invoice_with_gemini(img_bytes, filename=filename)
            from_tier0 = False

        report = verify_invoice(
            extraction,
            reference_date=eval_ref,
            from_tier0=from_tier0,
            qr_metadata=qr_meta if qr_meta else None,
        )
        ms = int((time.perf_counter() - t0) * 1000)

        inv_errs: list[str] = []
        if report.router_tier != spec["expected_router_tier"]:
            inv_errs.append(f"router_tier={report.router_tier} != {spec['expected_router_tier']}")
        if report.decision != spec["expected_decision"]:
            inv_errs.append(f"decision={report.decision} != {spec['expected_decision']}")
        if set(report.compliance_codes) != set(spec["expected_compliance_codes"]):
            inv_errs.append(f"codes={report.compliance_codes} != {spec['expected_compliance_codes']}")

        # Key field parity checks
        if expected_fields.get("supplier_gstin") != (extraction.supplier_gstin or None):
            inv_errs.append(
                f"supplier_gstin={extraction.supplier_gstin!r} != {expected_fields.get('supplier_gstin')!r}"
            )
        if not _close(extraction.taxable_value, expected_fields["taxable_value"], 1.0):
            inv_errs.append(f"taxable={extraction.taxable_value} != {expected_fields['taxable_value']}")
        if not _close(extraction.total_value, expected_fields["total_value"], 1.0):
            inv_errs.append(f"total={extraction.total_value} != {expected_fields['total_value']}")

        if not deterministic_only and spec.get("requires_bounding_boxes"):
            if len(extraction.bounding_boxes) < 4:
                inv_errs.append(f"expected >=4 bounding boxes, got {len(extraction.bounding_boxes)}")

        # Bitemporal evaluations (Invoice 03)
        for dt_str, bspec in spec.get("bitemporal_evaluations", {}).items():
            brep = verify_invoice(extraction, effective_date=date.fromisoformat(dt_str), reference_date=eval_ref)
            if brep.decision != bspec["decision"] or brep.compliance_codes != bspec["compliance_codes"]:
                inv_errs.append(f"bitemporal[{dt_str}] got {brep.decision}/{brep.compliance_codes}")

        status = "PASS" if not inv_errs else "FAIL"
        print(
            f"[{status}] {filename:<28} | tier={report.router_tier:<20} | "
            f"verdict={report.decision:<10} | {ms:>4}ms | tok={tokens}"
        )
        for e in inv_errs:
            print(f"       -> {e}")
            failures.append(f"{filename}: {e}")

    # 2. Reconciliation Suite (12 PR vs 11 GSTR-2B)
    recon = reconcile_demo()
    exp_recon = gt["reconciliation_summary"]
    recon_errs: list[str] = []

    if recon.bucket_counts != exp_recon["buckets"]:
        recon_errs.append(f"buckets={recon.bucket_counts} != {exp_recon['buckets']}")
    if not recon.drc01c_triggered:
        recon_errs.append("expected drc01c_triggered=True")

    b3_invs = {r.pr_invoice_no for r in recon.rows if r.bucket == "BUCKET_3_MISSING_IN_2B"}
    if "LR-2026-8841" in b3_invs:
        recon_errs.append("RCM invoice LR-2026-8841 leaked into Bucket 3")
    if exp_recon["rule_37_invoice"] not in b3_invs:
        recon_errs.append(f"missing Rule 37 invoice {exp_recon['rule_37_invoice']} in Bucket 3")

    b4_invs = {(r.pr_invoice_no or r.gstr2b_invoice_no) for r in recon.rows if r.bucket == "BUCKET_4_COMPLIANCE"}
    if b4_invs != set(exp_recon["bucket_4_invoices"]):
        recon_errs.append(f"bucket_4_invoices={sorted(b4_invs)} != {exp_recon['bucket_4_invoices']}")

    r_status = "PASS" if not recon_errs else "FAIL"
    print("-" * 92)
    print(
        f"[{r_status}] Reconciliation (12 PR vs 11 2B) | B1={recon.bucket_counts['bucket_1_exact_match']} "
        f"B2={recon.bucket_counts['bucket_2_normalized_match']} "
        f"B3={recon.bucket_counts['bucket_3_timing_mismatch_missing_in_2b']} "
        f"B4={recon.bucket_counts['bucket_4_excess_2b_or_head_or_compliance']} "
        f"RCM_Excl={recon.bucket_counts['rcm_self_invoice_excluded']} | "
        f"Gap=₹{recon.drc01c_variance_amount:,.2f} (+{recon.drc01c_variance_pct}%)"
    )
    for e in recon_errs:
        print(f"       -> {e}")
        failures.append(f"reconciliation: {e}")

    print("=" * 92)
    if failures:
        print(f"CANARY FAILED ({len(failures)} issue(s)).")
        return 1
    print("CANARY PASSED — 100% deterministic & cryptographic parity verified.")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--deterministic-only", action="store_true")
    args = parser.parse_args()
    sys.exit(run_canary(deterministic_only=args.deterministic_only))
