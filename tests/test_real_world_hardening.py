"""Regression tests for real-world upload hardening, QR forensics, DPDP PII, KPI dedup & Tab 1↔2 sync."""

from __future__ import annotations

import io
import os
import tempfile
import uuid
from datetime import date, datetime, timezone
from pathlib import Path

import cv2
import jwt
import numpy as np
import qrcode
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas

import app.config as cfg
import app.db as db_mod
from app import gemini_agent
from app.models import InvoiceAuditRecord, InvoiceExtraction
from app.privacy import DPDPShield
from app.verifier import try_tier0_qr_verification, verify_invoice


def _make_isolated_client() -> TestClient:
    tmp_db = Path(tempfile.gettempdir()) / f"finaudit_harden_{os.getpid()}_{uuid.uuid4().hex[:6]}.db"
    os.environ["FINAUDIT_DB_PATH"] = str(tmp_db)
    cfg.DB_PATH = str(tmp_db)
    db_mod.DB_PATH = str(tmp_db)
    db_mod.init_db()
    from app.main import app

    return TestClient(app)


def _qr_png_bytes(payload: str) -> bytes:
    qr = qrcode.QRCode(version=None, error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=12, border=8)
    qr.add_data(payload)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white").convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_non_invoice_and_logo_only_empty_doc_blocked():
    # Explicit is_tax_invoice=False
    ext_flag = InvoiceExtraction(
        is_tax_invoice=False,
        document_rejection_reason="Sample brand logo image, not an invoice.",
        supplier_name="SAMPLE_LOGO",
    )
    rep1 = verify_invoice(ext_flag)
    assert rep1.decision == "BLOCK"
    assert rep1.router_tier == "TIER_3_HUMAN_REVIEW"
    assert rep1.compliance_codes == ["INVALID_TAX_DOCUMENT"]
    assert rep1.itc_eligible == 0.0
    assert rep1.itc_at_risk == 0.0

    # Even if LLM leaves is_tax_invoice=True, empty invoice_no/value/lines is blocked
    ext_empty = InvoiceExtraction(supplier_name="SAMPLE_LOGO", invoice_no="", taxable_value=0.0, total_value=0.0)
    rep2 = verify_invoice(ext_empty)
    assert rep2.decision == "BLOCK"
    assert "INVALID_TAX_DOCUMENT" in rep2.compliance_codes


def test_unregistered_supplier_charging_gst_and_no_false_gta_rcm():
    ext = InvoiceExtraction(
        supplier_gstin=None,
        supplier_gstin_raw="PAN : 26CORPP3939N1",
        supplier_name="GUJARAT FREIGHT TOOLS",
        supplier_country="IN",
        buyer_gstin="32AABBA7890B1ZB",
        invoice_no="GST-3425-26",
        invoice_date="2025-07-23",
        hsn_code="8302",
        taxable_value=3805.0,
        gst_rate=18.0,
        igst=684.90,
        total_value=4490.0,
        rcm_applicable=False,
    )
    rep = verify_invoice(
        ext,
        from_tier0=False,
        qr_metadata={
            "qr_detected": True,
            "signature_valid": False,
            "qr_kind": "UPI_PAYMENT_QR",
            "qr_box_2d": [700, 440, 800, 560],
            "reason": "UPI QR",
        },
        reference_date=date(2026, 12, 18),
    )
    assert rep.decision == "BLOCK"
    assert rep.router_tier == "TIER_3_HUMAN_REVIEW"
    assert "UNREGISTERED_TAX_COLLECTION_SEC32" in rep.compliance_codes
    assert "UNSIGNED_NON_IRP_QR" in rep.compliance_codes
    assert "RCMDOM_30DAY_CLOCK" not in rep.compliance_codes
    assert rep.rcm_cash_liability == 0.0
    assert rep.itc_eligible == 0.0
    assert rep.itc_at_risk == 684.90


def test_overdue_rcm_clock_reports_overdue_not_negative_days_left():
    ext = InvoiceExtraction(
        supplier_gstin=None,
        supplier_gstin_raw="UNREGISTERED",
        supplier_name="Shree Ganesh Roadways",
        invoice_no="LR-OLD-01",
        invoice_date="2025-07-23",
        hsn_code="996511",
        taxable_value=10000.0,
        gst_rate=0.0,
        total_value=10000.0,
        rcm_applicable=True,
    )
    rep = verify_invoice(ext, reference_date=date(2026, 12, 18))
    assert rep.decision == "WARN_BLOCK"
    rcm_check = next(c for c in rep.checks if c.check_id == "rcm_rule47a")
    assert "OVERDUE by" in rcm_check.summary
    assert "Sec 50" in rcm_check.summary
    assert "d left" not in rcm_check.summary


def test_qr_forensics_tampered_external_upi_and_pdf_tier0():
    # 1. UPI QR classified properly (not treated as IRP signature)
    upi_bytes = _qr_png_bytes("upi://pay?pa=ifox@icici&pn=GujaratFreight&am=4490")
    ok_upi, _, meta_upi = try_tier0_qr_verification(upi_bytes, filename="upi.png")
    assert ok_upi is False
    assert meta_upi["qr_detected"] is True
    assert meta_upi["qr_kind"] == "UPI_PAYMENT_QR"

    # 2. Tampered NIC-IRP-DEMO JWT -> BLOCK (QR_SIGNATURE_INVALID)
    rogue_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rogue_pem = rogue_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    tampered_jwt = jwt.encode(
        {"iss": "NIC-IRP-DEMO", "SellerGstin": "29AAPFU0939F1ZR", "DocNo": "INV/1", "TotInvVal": 100.0},
        rogue_pem,
        algorithm="RS256",
    )
    ok_t, _, meta_t = try_tier0_qr_verification(_qr_png_bytes(tampered_jwt), filename="tampered.png")
    assert ok_t is False
    assert meta_t["qr_kind"] == "TAMPERED_IRP_SIGNATURE"
    base_ext = InvoiceExtraction(
        supplier_gstin="29AAPFU0939F1ZR",
        invoice_no="INV/1",
        invoice_date="2026-11-12",
        hsn_code="847130",
        taxable_value=100.0,
        gst_rate=18.0,
        igst=18.0,
        total_value=118.0,
    )
    rep_t = verify_invoice(base_ext, from_tier0=False, qr_metadata=meta_t)
    assert rep_t.decision == "BLOCK"
    assert "QR_SIGNATURE_INVALID" in rep_t.compliance_codes

    # 3. External NIC JWT: matching passes INFO, photoshopped total triggers BLOCK (QR_OCR_CLAIMS_MISMATCH)
    ext_jwt = jwt.encode(
        {"iss": "NIC-IRP-PROD", "SellerGstin": "29AAPFU0939F1ZR", "DocNo": "INV/1", "TotInvVal": 118.0},
        rogue_pem,
        algorithm="RS256",
    )
    ok_e, _, meta_e = try_tier0_qr_verification(_qr_png_bytes(ext_jwt), filename="external.png")
    assert ok_e is False
    assert meta_e["qr_kind"] == "EXTERNAL_IRP_JWT_UNVERIFIED_KEY"
    rep_e_ok = verify_invoice(base_ext.model_copy(deep=True), from_tier0=False, qr_metadata=meta_e)
    assert rep_e_ok.decision == "PASS"
    bad_tot_ext = base_ext.model_copy(deep=True)
    bad_tot_ext.total_value = 999.0
    rep_e_bad = verify_invoice(bad_tot_ext, from_tier0=False, qr_metadata=meta_e)
    assert rep_e_bad.decision == "BLOCK"
    assert "QR_OCR_CLAIMS_MISMATCH" in rep_e_bad.compliance_codes

    # 4. PDF e-invoice signed with demo IRP key passes Tier 0 via pypdfium2
    inv01_json = (Path(cfg.DEMO_INVOICES_DIR) / "01_einvoice_valid_qr.json").read_text(encoding="utf-8")
    import json

    signed_qr = json.loads(inv01_json)["SignedQRCode"]
    qr_img_bytes = _qr_png_bytes(signed_qr)
    pdf_buf = io.BytesIO()
    c = canvas.Canvas(pdf_buf, pagesize=(595, 842))
    c.drawString(50, 790, "Vanguard Compute Systems Pvt Ltd — Signed e-Invoice PDF")
    c.drawImage(ImageReader(io.BytesIO(qr_img_bytes)), 360, 620, width=180, height=180)
    c.showPage()
    c.save()
    ok_pdf, ext_pdf, meta_pdf = try_tier0_qr_verification(pdf_buf.getvalue(), filename="01_signed.pdf")
    assert ok_pdf is True
    assert ext_pdf is not None
    assert meta_pdf["signature_valid"] is True
    assert ext_pdf.invoice_no == "INV/26-27/101"


def test_dpdp_upi_acc_number_and_real_upload_pii_extraction_and_run_id_tool():
    client = _make_isolated_client()

    # 1. DPDPShield masks UPI VPA & Acc. Number variants
    shield = DPDPShield()
    raw = "UPI: ifox@icici | Acc. Number 2715500356 | Email: ops@acme.in | Phone: 9878789878"
    masked = shield.mask_text(raw)
    assert "ifox@icici" not in masked and "<UPI_1>" in masked
    assert "2715500356" not in masked and "<BANK_1>" in masked
    assert "ops@acme.in" not in masked and "<EMAIL_1>" in masked
    assert "9878789878" not in masked and "<PHONE_1>" in masked
    assert shield.rehydrate(masked) == raw

    # 2. Custom upload's extracted PII flows through get_invoice_audit_details -> DPDPShield
    ext = InvoiceExtraction(
        supplier_gstin="29AAPFU0939F1ZR",
        supplier_name="Custom Corp",
        supplier_email="bill@customcorp.in",
        supplier_phone="9876543210",
        bank_account="445566778899",
        bank_ifsc="ICIC0000123",
        upi_id="custom@icici",
        invoice_no="CUST-PII-1",
        invoice_date="2026-11-12",
        hsn_code="847130",
        taxable_value=1000.0,
        gst_rate=18.0,
        igst=180.0,
        total_value=1180.0,
    )
    rec = InvoiceAuditRecord(
        audit_id="aud_cust_pii",
        filename="custom_pii.png",
        image_url="/uploads/custom_pii.png",
        is_demo=False,
        model_used="gemini-helium",
        tokens_used=100,
        latency_ms=50,
        extraction=ext,
        verification=verify_invoice(ext),
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    db_mod.save_audit(rec)
    tool_out = gemini_agent._execute_local_tool("get_invoice_audit_details", {"audit_id": "aud_cust_pii"})
    masked_tool = shield.mask_data(tool_out)
    import json

    blob = json.dumps(masked_tool)
    for secret in ("bill@customcorp.in", "9876543210", "445566778899", "ICIC0000123", "custom@icici"):
        assert secret not in blob

    # 3. get_reconciliation_summary honors explicit run_id
    r1 = client.post("/api/reconcile/demo").json()["reconciliation"]
    r2 = client.post("/api/reconcile/demo").json()["reconciliation"]
    assert r1["run_id"] != r2["run_id"]
    fetched = gemini_agent._execute_local_tool("get_reconciliation_summary", {"run_id": r1["run_id"]})
    assert fetched["run_id"] == r1["run_id"]


def test_kpi_demo_custom_counts_dedup_and_tab1_sync_to_recon():
    client = _make_isolated_client()
    # Audit Tier 0 demo invoice (01)
    client.post("/api/invoices/audit-demo/01_einvoice_valid_qr.png")
    # Save 1 custom valid invoice NOT in sample PR + 1 invalid non-invoice doc
    ext_custom = InvoiceExtraction(
        supplier_gstin="29AAPFU0939F1ZR",
        supplier_name="Sync Vendor Ltd",
        invoice_no="SYNC-2026-777",
        invoice_date="2026-11-20",
        hsn_code="847130",
        taxable_value=10000.0,
        gst_rate=18.0,
        igst=1800.0,
        total_value=11800.0,
    )
    db_mod.save_audit(
        InvoiceAuditRecord(
            audit_id="aud_sync_1",
            filename="sync_custom.png",
            image_url="/uploads/sync_custom.png",
            is_demo=False,
            model_used="gemini-helium",
            tokens_used=50,
            latency_ms=40,
            extraction=ext_custom,
            verification=verify_invoice(ext_custom),
            created_at=datetime.now(timezone.utc).isoformat(),
        )
    )
    db_mod.save_audit(
        InvoiceAuditRecord(
            audit_id="aud_bad_doc",
            filename="logo_only.png",
            image_url="/uploads/logo_only.png",
            is_demo=False,
            model_used="gemini-helium",
            tokens_used=50,
            latency_ms=40,
            extraction=InvoiceExtraction(is_tax_invoice=False, supplier_name="SAMPLE_LOGO"),
            verification=verify_invoice(InvoiceExtraction(is_tax_invoice=False, supplier_name="SAMPLE_LOGO")),
            created_at=datetime.now(timezone.utc).isoformat(),
        )
    )

    kpis = client.get("/api/kpis").json()
    assert kpis["demo_audited_count"] == 1
    assert kpis["custom_audited_count"] == 2
    assert "total_itc_at_risk" in kpis

    # Sync Tab 1 audits into Tab 2 reconciliation (adds SYNC-2026-777, skips invalid logo_only.png & existing INV/26-27/101)
    sync_res = client.post("/api/reconcile/sync-audits")
    assert sync_res.status_code == 200
    body = sync_res.json()
    assert body["synced_added"] == 1
    inv_nos = [r.get("pr_invoice_no") for r in body["reconciliation"]["rows"]]
    assert "SYNC-2026-777" in inv_nos
    assert "SAMPLE_LOGO" not in [r.get("supplier_name") for r in body["reconciliation"]["rows"]]
    # Syncing again is idempotent (0 newly added)
    sync_res2 = client.post("/api/reconcile/sync-audits")
    assert sync_res2.status_code == 200
    assert sync_res2.json()["synced_added"] == 0


def test_multislab_math_decorative_qr_quarantine_blast_filter_and_total_tokens():
    from app import policy_engine
    from app.models import AgentResolution, LineItem, PolicyParameters, PolicyVersion

    client = _make_isolated_client()

    # 1. Valid multi-slab invoice (5% + 18% on same bill) MUST PASS (no false ARITHMETIC_MISMATCH)
    ext_multi_ok = InvoiceExtraction(
        supplier_gstin="29AAPFU0939F1ZR",
        buyer_gstin="27AAACC1206D1ZG",
        supplier_name="MultiSlab Supplies Pvt Ltd",
        invoice_no="MS-2026-01",
        invoice_date="2026-11-12",
        hsn_code="847130",
        taxable_value=20000.0,
        gst_rate=18.0,
        igst=2300.0,
        total_value=22300.0,
        line_items=[
            LineItem(sl=1, description="5% item", hsn_code="090111", qty=1, rate=10000.0, taxable_value=10000.0, gst_rate=5.0, igst=500.0),
            LineItem(sl=2, description="18% item", hsn_code="847130", qty=1, rate=10000.0, taxable_value=10000.0, gst_rate=18.0, igst=1800.0),
        ],
    )
    rep_ok = verify_invoice(ext_multi_ok)
    assert rep_ok.decision == "PASS"
    assert "ARITHMETIC_MISMATCH" not in rep_ok.compliance_codes

    # 2. Mismatched tax on multi-slab invoice (printed total == computed total, wrong tax vs rate)
    ext_multi_bad = ext_multi_ok.model_copy(deep=True)
    ext_multi_bad.invoice_no = "MS-2026-BAD"
    ext_multi_bad.igst = 2100.0
    ext_multi_bad.total_value = 22100.0
    rep_bad = verify_invoice(ext_multi_bad)
    assert rep_bad.decision == "BLOCK"
    assert "ARITHMETIC_MISMATCH" in rep_bad.compliance_codes
    arith_chk = next(c for c in rep_bad.checks if c.check_id == "arithmetic")
    assert "Charged tax" in arith_chk.summary
    assert "≠ expected tax" in arith_chk.summary
    assert "≠ computed total" not in arith_chk.summary

    # 3. Vision sees QR (has_qr=True) but OpenCV cannot decode (qr_detected=False) -> UNREADABLE_OR_DECORATIVE_QR
    ext_qr_fake = ext_multi_ok.model_copy(deep=True)
    ext_qr_fake.has_qr = True
    rep_qr = verify_invoice(ext_qr_fake, from_tier0=False, qr_metadata={"qr_detected": False, "reason": "No QR"})
    assert "UNREADABLE_OR_DECORATIVE_QR" in rep_qr.compliance_codes
    qr_chk = next(c for c in rep_qr.checks if c.check_id == "qr_rs256")
    assert qr_chk.status == "WARN"

    # 4. Sync Tab 1 Audits quarantines BLOCK invoices while syncing eligible invoices
    db_mod.save_audit(
        InvoiceAuditRecord(
            audit_id="aud_blk_sync",
            filename="blk.png",
            image_url="/uploads/blk.png",
            is_demo=False,
            model_used="gemini-helium",
            tokens_used=120,
            latency_ms=40,
            extraction=ext_multi_bad,
            verification=rep_bad,
            created_at=datetime.now(timezone.utc).isoformat(),
        )
    )
    db_mod.save_audit(
        InvoiceAuditRecord(
            audit_id="aud_ok_sync",
            filename="ok.png",
            image_url="/uploads/ok.png",
            is_demo=False,
            model_used="gemini-helium",
            tokens_used=80,
            latency_ms=40,
            extraction=ext_multi_ok,
            verification=rep_ok,
            created_at=datetime.now(timezone.utc).isoformat(),
        )
    )
    db_mod.save_audit(
        InvoiceAuditRecord(
            audit_id="aud_invalid_blast",
            filename="meme.png",
            image_url="/uploads/meme.png",
            is_demo=False,
            model_used="gemini-helium",
            tokens_used=50,
            latency_ms=40,
            extraction=InvoiceExtraction(is_tax_invoice=False, supplier_name="SAMPLE_LOGO"),
            verification=verify_invoice(InvoiceExtraction(is_tax_invoice=False, supplier_name="SAMPLE_LOGO")),
            created_at=datetime.now(timezone.utc).isoformat(),
        )
    )
    sync = client.post("/api/reconcile/sync-audits").json()
    assert sync["synced_added"] == 1
    assert sync["quarantined_blocked"] == 1
    synced_inv_nos = [r.get("pr_invoice_no") for r in sync["reconciliation"]["rows"]]
    assert "MS-2026-01" in synced_inv_nos

    # 5. Blast radius excludes INVALID_TAX_DOCUMENT rows
    active_pol = db_mod.get_active_policy()
    blast = policy_engine.compute_blast_radius(PolicyParameters(), active_pol)
    assert all(d.filename != "meme.png" for d in blast.invoice_diffs)

    # 6. KPI llm_tokens_used sums audits + agent_resolutions + policy_proposals
    db_mod.save_resolution(
        AgentResolution(
            resolution_id="res_tok_1",
            target_type="invoice",
            target_id="aud_ok_sync",
            artifact_type="vendor_email",
            model_used="gemini-4-neon",
            tokens_used=300,
            markdown_output="Draft",
            created_at=datetime.now(timezone.utc).isoformat(),
        )
    )
    kpis = client.get("/api/kpis").json()
    assert kpis["llm_tokens_used"] == 120 + 80 + 50 + 300


def test_rcm_month_name_and_missing_date_and_multiline_dual_slab_violations():
    from app.models import HsnRateOverride, LineItem, PolicyParameters

    # 1. Month-name dates parse cleanly for RCM 30-day Rule 47A clock
    ext_rcm_text_dt = InvoiceExtraction(
        supplier_gstin=None,
        supplier_gstin_raw="Foreign SaaS",
        supplier_name="CloudVector Inc., Delaware, USA",
        supplier_country="US",
        buyer_gstin="27AAACC1206D1ZG",
        invoice_no="CV-TXT-01",
        invoice_date="10 Dec 2026",
        hsn_code="998314",
        taxable_value=86000.0,
        gst_rate=0.0,
        total_value=86000.0,
        rcm_applicable=True,
    )
    rep_txt = verify_invoice(ext_rcm_text_dt, reference_date=date(2026, 12, 18))
    assert rep_txt.decision == "WARN_BLOCK"
    assert rep_txt.rcm_cash_liability == 15480.0
    assert rep_txt.rcm_self_invoice_deadline == "2027-01-09"
    assert "RCMIMP_30DAY_CLOCK" in rep_txt.compliance_codes

    # 2. Missing/unparseable date on RCM invoice NEVER silently returns PASS with ₹0
    ext_rcm_no_dt = ext_rcm_text_dt.model_copy(deep=True)
    ext_rcm_no_dt.invoice_date = ""
    rep_no_dt = verify_invoice(ext_rcm_no_dt, reference_date=date(2026, 12, 18))
    assert rep_no_dt.decision == "WARN_BLOCK"
    assert rep_no_dt.rcm_cash_liability == 15480.0
    assert rep_no_dt.rcm_self_invoice_deadline is None
    assert "RCM_INVOICE_DATE_MISSING" in rep_no_dt.compliance_codes
    assert "RCMIMP_30DAY_CLOCK" in rep_no_dt.compliance_codes

    # 3. Domestic GTA RCM does NOT emit outward e-Invoice code IRP_30DAY_UPLOAD_CUTOFF
    ext_gta = InvoiceExtraction(
        supplier_gstin=None,
        supplier_gstin_raw="UNREGISTERED",
        supplier_name="Shree Ganesh Roadways",
        invoice_no="LR-2026-9999",
        invoice_date="2026-12-05",
        hsn_code="996511",
        taxable_value=48000.0,
        gst_rate=0.0,
        total_value=48000.0,
        rcm_applicable=True,
    )
    rep_gta = verify_invoice(ext_gta, reference_date=date(2026, 12, 18))
    assert "IRP_30DAY_UPLOAD_CUTOFF" not in rep_gta.compliance_codes
    assert "RCMDOM_30DAY_CLOCK" in rep_gta.compliance_codes

    # 4. Multi-line invoice with BOTH HSN override & GST 2.0 legacy slab violations emits BOTH codes
    pol = PolicyParameters(
        hsn_rate_overrides=[
            HsnRateOverride(hsn_prefix="820750", allowed_rates=[5.0], effective_from="2026-11-01")
        ]
    )
    ext_dual = InvoiceExtraction(
        supplier_gstin="27AABCS1429B1ZU",
        buyer_gstin="27AAACC1206D1ZG",
        invoice_no="DUAL-SLAB-1",
        invoice_date="2026-11-18",
        hsn_code="820750",
        taxable_value=200000.0,
        gst_rate=18.0,
        cgst=15000.0,
        sgst=15000.0,
        igst=0.0,
        total_value=230000.0,
        line_items=[
            LineItem(sl=1, description="Tool", hsn_code="820750", taxable_value=100000.0, gst_rate=18.0, cgst=9000.0, sgst=9000.0),
            LineItem(sl=2, description="Polymer", hsn_code="392690", taxable_value=100000.0, gst_rate=12.0, cgst=6000.0, sgst=6000.0),
        ],
    )
    rep_dual = verify_invoice(ext_dual, policy=pol)
    assert rep_dual.decision == "BLOCK"
    assert "HSN_RATE_OVERRIDE_MISMATCH" in rep_dual.compliance_codes
    assert "GST2_LEGACY_SLAB" in rep_dual.compliance_codes


def test_reconciler_zero_2b_drc01c_sanitization_cn_b3_and_csv_formula_neutralization():
    import pytest
    from app.reconciler import reconcile_datasets, sync_audited_invoices_into_reconciliation

    # 1. Zero GSTR-2B ITC with positive PR ITC MUST trigger DRC-01C (variance_pct == 100.0)
    pr_csv = (
        "supplier_gstin,supplier_name,doc_type,invoice_no,invoice_date,taxable_value,cgst,sgst,igst,total_value,hsn_code,category,days_unpaid,rcm_applicable\n"
        '27AABCS1429B1ZU,Vendor A,INV,INV-1,2026-11-18,"1,00,000",9000,9000,0,"1,18,000",820750,goods, 30.0 ,N\n'
    )
    empty_2b_bom = '\ufeff{"gstin":"27AAACC1206D1ZG","return_period":"112026","records":[]}'
    rep = reconcile_datasets(pr_csv, empty_2b_bom)
    assert rep.total_pr_itc == 18000.0
    assert rep.total_2b_itc == 0.0
    assert rep.drc01c_variance_pct == 100.0
    assert rep.drc01c_triggered is True
    assert rep.rows[0].days_unpaid == 30

    # 2. Non-dict GSTR-2B JSON raises clean ValueError
    with pytest.raises(ValueError):
        reconcile_datasets(pr_csv, "[]")

    # 3. Missing Credit Note (CN) in Bucket 3 does NOT inflate itc_at_risk_bucket3 positively
    pr_cn = (
        "supplier_gstin,supplier_name,doc_type,invoice_no,invoice_date,taxable_value,cgst,sgst,igst,total_value,hsn_code,category,days_unpaid,rcm_applicable\n"
        "27AABCS1429B1ZU,Vendor A,CN,CN-MISS-1,2026-11-18,100000,9000,9000,0,118000,820750,goods,10,N\n"
    )
    rep_cn = reconcile_datasets(pr_cn, '{"gstin":"27AAACC1206D1ZG","return_period":"112026","records":[]}')
    assert rep_cn.total_pr_itc == -18000.0
    assert rep_cn.itc_at_risk_bucket3 == 0.0
    assert rep_cn.rows[0].itc_impact == 0.0

    # 4. Syncing OCR fields neutralizes leading spreadsheet formula characters (=, +, -, @)
    client = _make_isolated_client()
    ext_formula = InvoiceExtraction(
        supplier_gstin="29AAPFU0939F1ZR",
        supplier_name="=CMD|' /C calc'!A0",
        invoice_no="+INV-FORMULA-1",
        invoice_date="2026-11-20",
        hsn_code="847130",
        taxable_value=10000.0,
        gst_rate=18.0,
        igst=1800.0,
        total_value=11800.0,
    )
    db_mod.save_audit(
        InvoiceAuditRecord(
            audit_id="aud_formula_1",
            filename="formula.png",
            image_url="/uploads/formula.png",
            is_demo=False,
            model_used="gemini-helium",
            tokens_used=50,
            latency_ms=40,
            extraction=ext_formula,
            verification=verify_invoice(ext_formula),
            created_at=datetime.now(timezone.utc).isoformat(),
        )
    )
    _, added, _ = sync_audited_invoices_into_reconciliation()
    assert added == 1
    active_ds = db_mod.get_active_recon_dataset()
    assert active_ds is not None
    assert "'=CMD|' /C calc'!A0" in active_ds["pr_csv_text"]
    assert "'+INV-FORMULA-1" in active_ds["pr_csv_text"]
    assert client.get("/health").status_code == 200

