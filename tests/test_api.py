"""FastAPI integration tests (works without GEMINI_API_KEY via Tier 0 & Recon)."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient


def _make_client() -> TestClient:
    tmp_db = Path(tempfile.gettempdir()) / f"finaudit_test_{os.getpid()}.db"
    os.environ["FINAUDIT_DB_PATH"] = str(tmp_db)
    import app.config as cfg
    import app.db as db_mod
    from app.main import app

    cfg.DB_PATH = str(tmp_db)
    db_mod.DB_PATH = str(tmp_db)
    db_mod.init_db()
    return TestClient(app)


def test_health_and_index():
    client = _make_client()
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"
    assert "decision_model" in r.json()

    home = client.get("/")
    assert home.status_code == 200
    assert "FinAudit" in home.text
    assert "dompurify" in home.text.lower()
    assert 'id="role-btn-partner"' in home.text and "role-active" in home.text
    assert home.headers.get("x-content-type-options") == "nosniff"
    assert home.headers.get("x-frame-options") == "SAMEORIGIN"
    assert home.headers.get("referrer-policy") == "same-origin"


def test_demo_catalog_and_tier0_audit_and_reeval():
    client = _make_client()
    cat = client.get("/api/demo/catalog")
    assert cat.status_code == 200
    assert len(cat.json()) == 6

    res = client.post("/api/invoices/audit-demo/01_einvoice_valid_qr.png")
    assert res.status_code == 200
    data = res.json()
    audit = data["audit"]
    assert audit["tokens_used"] == 0
    assert audit["verification"]["router_tier"] == "TIER_0_FAST_PATH"
    assert audit["verification"]["decision"] == "PASS"

    # Re-evaluate deterministically with same date
    re_ev = client.post(
        f"/api/invoices/{audit['audit_id']}/re-evaluate",
        json={"effective_date": "2026-11-12"},
    )
    assert re_ev.status_code == 200
    assert re_ev.json()["audit"]["verification"]["decision"] == "PASS"


def test_reconcile_demo_endpoint():
    from datetime import datetime, timezone
    import app.db as db_mod
    from app.models import AgentResolution

    client = _make_client()
    res = client.post("/api/reconcile/demo")
    assert res.status_code == 200
    recon = res.json()["reconciliation"]
    assert recon["bucket_counts"]["bucket_1_exact_match"] == 4
    assert recon["bucket_counts"]["bucket_2_normalized_match"] == 3
    assert recon["bucket_counts"]["bucket_3_timing_mismatch_missing_in_2b"] == 3
    assert recon["bucket_counts"]["bucket_4_excess_2b_or_head_or_compliance"] == 4
    assert recon["bucket_counts"]["rcm_self_invoice_excluded"] == 1
    assert recon["drc01c_triggered"] is True

    # Only restore a saved draft matching the active run_id (never another run's draft)
    db_mod.save_resolution(
        AgentResolution(
            resolution_id="res_recon_1",
            target_type="reconciliation",
            target_id=recon["run_id"],
            artifact_type="drc01c_reply",
            model_used="gemini-4-neon",
            markdown_output="## Run 1 DRC-01C Draft",
            created_at=datetime.now(timezone.utc).isoformat(),
        )
    )
    latest_1 = client.get("/api/reconcile/latest").json()
    assert len(latest_1["resolutions"]) == 1
    assert latest_1["resolutions"][0]["resolution_id"] == "res_recon_1"
    assert "res_recon_1" in client.get("/").text

    res2 = client.post("/api/reconcile/demo")
    assert res2.status_code == 200
    assert res2.json()["reconciliation"]["run_id"] != recon["run_id"]
    latest_2 = client.get("/api/reconcile/latest").json()
    assert latest_2["resolutions"] == []
    assert "res_recon_1" not in client.get("/").text


def test_reevaluate_is_non_persisted_and_passes_reference_date():
    import json
    from datetime import datetime, timezone
    import app.db as db_mod
    from app.config import GROUND_TRUTH_PATH
    from app.models import InvoiceAuditRecord, InvoiceExtraction
    from app.verifier import verify_invoice

    client = _make_client()
    gt = json.loads(Path(GROUND_TRUTH_PATH).read_text(encoding="utf-8"))

    # Seed Invoice 03 (12% legacy slab -> BLOCK on 2026-11-10)
    ext_03 = InvoiceExtraction.model_validate(gt["invoices"]["03_gst2_legacy_12pct.png"]["expected_extracted_fields"])
    ver_03 = verify_invoice(ext_03)
    rec_03 = InvoiceAuditRecord(
        audit_id="aud_test_03",
        filename="03_gst2_legacy_12pct.png",
        image_url="/demo-images/03_gst2_legacy_12pct.png",
        is_demo=True,
        model_used="gemini-helium",
        tokens_used=100,
        latency_ms=50,
        extraction=ext_03,
        verification=ver_03,
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    db_mod.save_audit(rec_03)
    kpis_before = client.get("/api/kpis").json()
    assert rec_03.verification.decision == "BLOCK"

    # Toggle to pre-reform date -> preview returns PASS, DB & KPIs stay BLOCK
    re_ev = client.post(
        "/api/invoices/aud_test_03/re-evaluate",
        json={"effective_date": "2025-09-15"},
    )
    assert re_ev.status_code == 200
    body = re_ev.json()
    assert body["is_preview"] is True
    assert body["audit"]["verification"]["decision"] == "PASS"
    assert body["kpis"] == kpis_before
    persisted = client.get("/api/invoices/aud_test_03").json()
    assert persisted["verification"]["decision"] == "BLOCK"

    # Seed Invoice 05 (Domestic GTA RCM, invoice_date=2026-12-05 -> deadline 2027-01-04)
    ext_05 = InvoiceExtraction.model_validate(gt["invoices"]["05_rcm_domestic_gta.png"]["expected_extracted_fields"])
    ver_05 = verify_invoice(ext_05)
    rec_05 = InvoiceAuditRecord(
        audit_id="aud_test_05",
        filename="05_rcm_domestic_gta.png",
        image_url="/demo-images/05_rcm_domestic_gta.png",
        is_demo=True,
        model_used="gemini-helium",
        tokens_used=100,
        latency_ms=50,
        extraction=ext_05,
        verification=ver_05,
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    db_mod.save_audit(rec_05)

    re_rcm = client.post(
        "/api/invoices/aud_test_05/re-evaluate",
        json={"effective_date": "2026-12-20", "reference_date": "2026-12-25"},
    )
    assert re_rcm.status_code == 200
    assert re_rcm.json()["audit"]["verification"]["rcm_days_remaining"] == 10  # 2027-01-04 - 2026-12-25

    # Without explicit reference_date, effective_date is used as reference_date
    re_rcm_default = client.post(
        "/api/invoices/aud_test_05/re-evaluate",
        json={"effective_date": "2026-12-20"},
    )
    assert re_rcm_default.status_code == 200
    assert re_rcm_default.json()["audit"]["verification"]["rcm_days_remaining"] == 15  # 2027-01-04 - 2026-12-20


def test_upload_accepts_pdf(monkeypatch):
    import app.main as main_mod
    from app.models import InvoiceExtraction

    client = _make_client()
    captured: dict = {}

    def _fake_extract(image_bytes: bytes, filename: str, mime_type: str | None = None):
        captured["filename"] = filename
        captured["mime_type"] = mime_type
        ext = InvoiceExtraction(
            supplier_gstin="29AAPFU0939F1ZR",
            buyer_gstin="27AAACC1206D1ZG",
            supplier_name="PDF Vendor Pvt Ltd",
            invoice_no="PDF-2026-01",
            invoice_date="2026-11-12",
            hsn_code="847130",
            taxable_value=1000.0,
            gst_rate=18.0,
            igst=180.0,
            total_value=1180.0,
        )
        return ext, "gemini-helium", 55

    monkeypatch.setattr(main_mod, "extract_invoice_with_gemini", _fake_extract)
    res = client.post(
        "/api/invoices/upload",
        files={"file": ("invoice.pdf", b"%PDF-1.4 dummy", "application/pdf")},
    )
    assert res.status_code == 200
    assert captured["mime_type"] == "application/pdf"
    assert res.json()["audit"]["image_url"].endswith(".pdf")

    bad = client.post(
        "/api/invoices/upload",
        files={"file": ("notes.txt", b"hello", "text/plain")},
    )
    assert bad.status_code == 400
    assert "PDF" in bad.json()["detail"]


def test_security_hardening_xss_uploads_bom_and_agent_404(monkeypatch):
    import json
    import app.config as cfg
    import app.main as main_mod

    client = _make_client()

    # 1. Demo audit rejects non-image/non-PDF companion JSON
    bad_demo = client.post("/api/invoices/audit-demo/01_einvoice_valid_qr.json")
    assert bad_demo.status_code == 400

    # 2. Invoice upload rejects 0-byte files & magic-byte mismatches without leaving files on disk
    empty_up = client.post(
        "/api/invoices/upload",
        files={"file": ("empty.png", b"", "image/png")},
    )
    assert empty_up.status_code == 400
    assert "empty" in empty_up.json()["detail"].lower()

    before_uploads = set(cfg.UPLOAD_DIR.iterdir())
    fake_png = client.post(
        "/api/invoices/upload",
        files={"file": ("spoofed.png", b"<html><script>alert(1)</script></html>", "image/png")},
    )
    assert fake_png.status_code == 400
    assert "PNG" in fake_png.json()["detail"]
    assert set(cfg.UPLOAD_DIR.iterdir()) == before_uploads

    # Failed extraction cleans up saved upload and returns generic 500 without leaking stack internals
    def _boom(*args, **kwargs):
        raise ValueError("secret-internal-path:/var/private/token")

    monkeypatch.setattr(main_mod, "extract_invoice_with_gemini", _boom)
    fail_up = client.post(
        "/api/invoices/upload",
        files={"file": ("will_fail.pdf", b"%PDF-1.4 dummy", "application/pdf")},
    )
    assert fail_up.status_code == 500
    assert "secret-internal-path" not in fail_up.json()["detail"]
    assert set(cfg.UPLOAD_DIR.iterdir()) == before_uploads

    # 3. Recon upload: rejects 0-byte, non-dict JSON, malformed JSON; accepts UTF-8 BOM JSON; escapes XSS on GET /
    csv_xss = (
        "supplier_gstin,supplier_name,doc_type,invoice_no,invoice_date,taxable_value,cgst,sgst,igst,total_value,hsn_code,category,days_unpaid,rcm_applicable\n"
        "27AAACC1206D1ZG,</script><svg/onload=alert(1)>,INV,INV/1,2026-11-10,1000,90,90,0,1180,847130,test,0,N\n"
    ).encode("utf-8")

    assert client.post(
        "/api/reconcile/upload",
        files={
            "purchase_register": ("pr.csv", b"", "text/csv"),
            "gstr2b": ("2b.json", b"{}", "application/json"),
        },
    ).status_code == 400

    assert client.post(
        "/api/reconcile/upload",
        files={
            "purchase_register": ("pr.csv", csv_xss, "text/csv"),
            "gstr2b": ("2b.json", b"[]", "application/json"),
        },
    ).status_code == 400

    assert client.post(
        "/api/reconcile/upload",
        files={
            "purchase_register": ("pr.csv", csv_xss, "text/csv"),
            "gstr2b": ("2b.json", b"{not-json", "application/json"),
        },
    ).status_code == 400

    bom_json = ("\ufeff" + json.dumps({"gstin": "27AAACC1206D1ZG", "return_period": "112026", "records": []})).encode("utf-8")
    ok_recon = client.post(
        "/api/reconcile/upload",
        files={
            "purchase_register": ("pr.csv", csv_xss, "text/csv"),
            "gstr2b": ("2b.json", bom_json, "application/json"),
        },
    )
    assert ok_recon.status_code == 200

    home_html = client.get("/").text
    assert "</script><svg/onload=alert(1)>" not in home_html
    assert r"\u003c/script\u003e\u003csvg/onload=alert(1)\u003e" in home_html

    # 4. Agent stream & JSON endpoints validate target_id before starting Gemini stream
    assert client.get(
        "/api/agent/investigate/stream",
        params={"target_type": "invoice", "target_id": "aud_does_not_exist"},
    ).status_code == 404
    assert client.get(
        "/api/agent/investigate/stream",
        params={"target_type": "reconciliation", "target_id": "recon_does_not_exist"},
    ).status_code == 404
    assert client.post(
        "/api/agent/investigate",
        json={"target_type": "invoice", "target_id": "aud_does_not_exist"},
    ).status_code == 404
