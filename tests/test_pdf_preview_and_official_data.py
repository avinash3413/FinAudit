"""Offline coverage for PDF PNG previews, official CBIC fixtures, and GSTN GSTR-2B JSON."""

from __future__ import annotations

import io
import json
import os
import tempfile
import uuid
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

import app.config as cfg
import app.db as db_mod
from app.models import InvoiceExtraction
from app.reconciler import normalize_gstr2b_payload, reconcile_datasets, reconcile_demo
from app.verifier import render_pdf_page1_png

ROOT = Path(__file__).resolve().parent.parent


def _make_client() -> TestClient:
    tmp_db = Path(tempfile.gettempdir()) / f"finaudit_pdf_official_{os.getpid()}_{uuid.uuid4().hex[:6]}.db"
    os.environ["FINAUDIT_DB_PATH"] = str(tmp_db)
    cfg.DB_PATH = str(tmp_db)
    db_mod.DB_PATH = str(tmp_db)
    db_mod.init_db()
    from app.main import app

    return TestClient(app)


def _gst_invoice_pdf_bytes() -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    c.setFont("Helvetica-Bold", 16)
    c.drawString(40, 800, "TAX INVOICE")
    c.setFont("Helvetica", 11)
    c.drawString(40, 770, "Supplier GSTIN: 27AABCS1429B1ZU")
    c.drawString(40, 752, "Buyer GSTIN: 27AAACC1206D1ZG")
    c.drawString(40, 734, "Invoice No: PDF-UI-2026-01")
    c.drawString(40, 716, "Invoice Date: 2026-11-18")
    c.drawString(40, 698, "HSN: 820750")
    c.drawString(40, 680, "Taxable Value: 100000.00")
    c.drawString(40, 662, "CGST 9%: 9000.00")
    c.drawString(40, 644, "SGST 9%: 9000.00")
    c.drawString(40, 626, "Grand Total: 118000.00")
    c.showPage()
    c.save()
    return buf.getvalue()


def test_render_pdf_page1_png_returns_png_bytes():
    png = render_pdf_page1_png(_gst_invoice_pdf_bytes())
    assert png is not None
    assert png.startswith(b"\x89PNG\r\n\x1a\n")
    with Image.open(io.BytesIO(png)) as img:
        assert img.format == "PNG"
        assert img.size[0] > 100 and img.size[1] > 100
        assert max(img.size) <= 1800


def test_render_pdf_page1_png_rejects_non_pdf_and_dummy_payload():
    assert render_pdf_page1_png(b"not-a-pdf") is None
    assert render_pdf_page1_png(b"%PDF-1.4 dummy") is None


def test_upload_pdf_exposes_png_preview_and_keeps_original_pdf_url(monkeypatch):
    import app.main as main_mod

    client = _make_client()

    def _fake_extract(image_bytes: bytes, filename: str, mime_type: str | None = None):
        ext = InvoiceExtraction(
            supplier_gstin="27AABCS1429B1ZU",
            buyer_gstin="27AAACC1206D1ZG",
            supplier_name="PDF Preview Vendor Pvt Ltd",
            invoice_no="PDF-UI-2026-01",
            invoice_date="2026-11-18",
            hsn_code="820750",
            taxable_value=100000.0,
            gst_rate=18.0,
            cgst=9000.0,
            sgst=9000.0,
            total_value=118000.0,
            bounding_boxes=[
                {
                    "field_name": "supplier_gstin",
                    "label": "Supplier GSTIN",
                    "value": "27AABCS1429B1ZU",
                    "box_2d": [120, 80, 160, 420],
                    "status": "error",
                },
                {
                    "field_name": "total_value",
                    "label": "Grand Total",
                    "value": "118000.00",
                    "box_2d": [360, 80, 400, 300],
                    "status": "error",
                },
            ],
        )
        return ext, "gemini-helium", 40

    monkeypatch.setattr(main_mod, "extract_invoice_with_gemini", _fake_extract)
    res = client.post(
        "/api/invoices/upload",
        files={"file": ("gst_invoice.pdf", _gst_invoice_pdf_bytes(), "application/pdf")},
    )
    assert res.status_code == 200
    audit = res.json()["audit"]
    assert audit["image_url"].endswith(".pdf")
    assert audit["preview_url"].endswith(".png")
    preview = client.get(audit["preview_url"])
    assert preview.status_code == 200
    assert preview.headers["content-type"].startswith("image/png")
    assert preview.content.startswith(b"\x89PNG\r\n\x1a\n")
    original = client.get(audit["image_url"])
    assert original.status_code == 200
    assert original.content.startswith(b"%PDF-")
    assert len(audit["extraction"]["bounding_boxes"]) == 2


def test_pdf_preview_endpoint_renders_page1_png(monkeypatch):
    import app.main as main_mod

    client = _make_client()
    monkeypatch.setattr(
        main_mod,
        "extract_invoice_with_gemini",
        lambda *a, **k: (
            InvoiceExtraction(
                supplier_gstin="27AABCS1429B1ZU",
                buyer_gstin="27AAACC1206D1ZG",
                invoice_no="PDF-UI-2026-01",
                invoice_date="2026-11-18",
                taxable_value=1000.0,
                gst_rate=18.0,
                cgst=90.0,
                sgst=90.0,
                total_value=1180.0,
            ),
            "gemini-helium",
            12,
        ),
    )
    audit = client.post(
        "/api/invoices/upload",
        files={"file": ("gst_invoice.pdf", _gst_invoice_pdf_bytes(), "application/pdf")},
    ).json()["audit"]
    preview = client.get(f"/api/invoices/{audit['audit_id']}/preview")
    assert preview.status_code == 200
    assert preview.headers["content-type"].startswith("image/png")
    assert preview.content.startswith(b"\x89PNG\r\n\x1a\n")


def test_ui_contract_uploaded_pdf_uses_img_overlay_not_iframe():
    html = (ROOT / "templates" / "index.html").read_text(encoding="utf-8")
    js = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
    assert 'id="invoice-img"' in html
    assert 'id="bbox-overlay"' in html
    assert "<iframe" not in html.lower()
    assert 'id="invoice-pdf"' not in html
    assert "preview_url" in js
    assert "pdfFrame.src" not in js
    assert "Open original PDF" in html or "Open original PDF" in js


def test_extractor_sends_rendered_pdf_page_as_png(monkeypatch):
    from types import SimpleNamespace
    import app.gemini_extractor as ext_mod

    captured: dict = {}
    valid_json = InvoiceExtraction(
        supplier_gstin="27AABCS1429B1ZU",
        invoice_no="PDF-UI-2026-01",
        invoice_date="2026-11-18",
        taxable_value=100.0,
        gst_rate=18.0,
        cgst=9.0,
        sgst=9.0,
        total_value=118.0,
    ).model_dump_json()

    class FakeClient:
        class interactions:
            @staticmethod
            def create(**kwargs):
                captured.update(kwargs)
                return SimpleNamespace(output_text=valid_json, usage=SimpleNamespace(total_tokens=9))

    monkeypatch.setattr(ext_mod, "_get_client", lambda api_key=None: FakeClient())
    ext_mod.extract_invoice_with_gemini(
        _gst_invoice_pdf_bytes(),
        filename="gst_invoice.pdf",
        mime_type="application/pdf",
        max_retries=0,
        base_delay=0.0,
    )
    media = captured["input"][1]
    assert media["type"] == "image"
    assert media["mime_type"] == "image/png"


def test_official_cbic_fixtures_are_listed_separately_from_demo_fixtures():
    client = _make_client()
    body = client.get("/api/policy/state").json()
    assert len(body["fixtures"]) == 3
    official = body["official_fixtures"]
    assert 2 <= len(official) <= 3
    refs = {fx["notification_ref"] for fx in official}
    assert "Notification No. 38/2023-Central Tax" in refs
    assert "Notification No. 10/2023-Central Tax" in refs
    for fx in official:
        assert fx.get("synthetic") is False
        assert fx.get("official") is True
        assert fx["issued_on"]
        assert "cbic.gov.in" in fx["source_url"] or "cbic-gst.gov.in" in fx["source_url"]
        assert fx["text"]
    html = client.get("/").text
    assert "Real CBIC Notifications" in html
    assert "Notification No. 38/2023-Central Tax" in html
    assert "Notification No. 10/2023-Central Tax" in html
    assert "DEMO-01/2026-CT(Rate)" in html


def test_official_cbic_fixture_ingest_uses_existing_fixture_id_path(monkeypatch):
    from app import policy_engine
    from app.models import DecisionGateScore, PolicyPatch

    client = _make_client()
    gate = DecisionGateScore(
        model_used="gemini-decision-2",
        fits_parameter_schema=0.2,
        fits_confidence=0.9,
        has_explicit_effective_date=0.95,
        date_confidence=0.95,
        is_binding_notification=0.96,
        binding_confidence=0.96,
        gate_passed=False,
        block_reasons=["No concrete 5-lever policy parameter changes extracted."],
    )
    monkeypatch.setattr(policy_engine, "run_decision_gate", lambda txt: (gate.model_copy(deep=True), 0))
    monkeypatch.setattr(
        policy_engine,
        "parse_circular_with_neon",
        lambda txt: (_ for _ in ()).throw(AssertionError("parser should not run when gate fails")),
    )
    res = client.post("/api/policy/ingest", json={"fixture_id": "cbic_38_2023_rule_88d"})
    assert res.status_code == 200
    prop = res.json()["proposal"]
    assert prop["source_type"] == "fixture"
    assert "38/2023" in (prop["source_label"] + prop["source_text"])
    assert "Rule 88D" in prop["source_text"]
    assert "GSTR-3B" in prop["source_text"]
    assert "GSTR-2B" in prop["source_text"]


def _official_gstr2b_payload() -> dict:
    return {
        "data": {
            "gstin": "27AAACC1206D1ZG",
            "rtnprd": "112026",
            "docdata": {
                "b2b": [
                    {
                        "ctin": "27AABCS1429B1ZU",
                        "trdnm": "MechTech Industrial Tooling Pvt Ltd",
                        "inv": [
                            {
                                "inum": "MT-2026-0204",
                                "idt": "18-11-2026",
                                "val": 177000.0,
                                "txval": 150000.0,
                                "igst": 0.0,
                                "cgst": 13500.0,
                                "sgst": 13500.0,
                            }
                        ],
                    },
                    {
                        "ctin": "29AAPFU0939F1ZR",
                        "trdnm": "Vanguard Compute Systems Pvt Ltd",
                        "inv": [
                            {
                                "inum": "INV/26-27/101",
                                "idt": "12-11-2026",
                                "val": 236000.0,
                                "itms": [
                                    {
                                        "num": 1,
                                        "itm_det": {
                                            "txval": 200000.0,
                                            "rt": 18.0,
                                            "iamt": 36000.0,
                                            "camt": 0.0,
                                            "samt": 0.0,
                                        },
                                    }
                                ],
                            }
                        ],
                    },
                ]
            },
        }
    }


def test_normalize_official_gstn_gstr2b_schema_flattens_b2b_invoices():
    normalized = normalize_gstr2b_payload(_official_gstr2b_payload())
    assert normalized["gstin"] == "27AAACC1206D1ZG"
    assert normalized["return_period"] == "112026"
    assert len(normalized["records"]) == 2
    mech = next(r for r in normalized["records"] if r["invoice_no"] == "MT-2026-0204")
    assert mech["supplier_gstin"] == "27AABCS1429B1ZU"
    assert mech["invoice_date"] == "2026-11-18"
    assert mech["taxable_value"] == 150000.0
    assert mech["cgst"] == 13500.0
    assert mech["sgst"] == 13500.0
    vanguard = next(r for r in normalized["records"] if r["invoice_no"] == "INV/26-27/101")
    assert vanguard["igst"] == 36000.0
    assert vanguard["taxable_value"] == 200000.0


def test_simplified_gstr2b_schema_remains_backward_compatible():
    simplified = json.loads((ROOT / "demo_data" / "gstr2b.json").read_text(encoding="utf-8"))
    normalized = normalize_gstr2b_payload(simplified)
    assert len(normalized["records"]) == 11
    assert normalized["records"][0]["invoice_no"] == simplified["records"][0]["invoice_no"]


def test_reconcile_official_gstn_schema_matches_purchase_register_rows():
    pr = (
        "supplier_gstin,supplier_name,doc_type,invoice_no,invoice_date,taxable_value,cgst,sgst,igst,total_value,hsn_code,category,days_unpaid,rcm_applicable\n"
        "27AABCS1429B1ZU,MechTech Industrial Tooling Pvt Ltd,INV,MT-2026-0204,2026-11-18,150000.0,13500.0,13500.0,0.0,177000.0,820750,goods,10,N\n"
        "29AAPFU0939F1ZR,Vanguard Compute Systems Pvt Ltd,INV,INV/26-27/101,2026-11-12,200000.0,0.0,0.0,36000.0,236000.0,847130,goods,10,N\n"
    )
    report = reconcile_datasets(pr, json.dumps(_official_gstr2b_payload()))
    assert report.gstr2b_row_count == 2
    assert report.bucket_counts["bucket_1_exact_match"] == 2
    assert report.drc01c_triggered is False


def test_custom_upload_accepts_official_gstn_gstr2b_json():
    client = _make_client()
    pr = (
        "supplier_gstin,supplier_name,doc_type,invoice_no,invoice_date,taxable_value,cgst,sgst,igst,total_value,hsn_code,category,days_unpaid,rcm_applicable\n"
        "27AABCS1429B1ZU,MechTech Industrial Tooling Pvt Ltd,INV,MT-2026-0204,2026-11-18,150000.0,13500.0,13500.0,0.0,177000.0,820750,goods,10,N\n"
    )
    res = client.post(
        "/api/reconcile/upload",
        files={
            "purchase_register": ("pr.csv", pr, "text/csv"),
            "gstr2b": ("gstr2b_official.json", json.dumps(_official_gstr2b_payload()), "application/json"),
        },
    )
    assert res.status_code == 200
    recon = res.json()["reconciliation"]
    assert recon["gstr2b_row_count"] == 2
    assert recon["dataset_source"] == "custom"


def test_official_gstn_sample_fixture_exists_and_demo_recon_numbers_are_unchanged():
    sample = ROOT / "demo_data" / "gstr2b_gstn_official.json"
    assert sample.exists()
    payload = json.loads(sample.read_text(encoding="utf-8"))
    normalized = normalize_gstr2b_payload(payload)
    assert normalized["records"]
    demo = reconcile_demo()
    assert demo.drc01c_variance_amount == 206999.25
    assert demo.drc01c_variance_pct == 121.48
    assert demo.blocked_itc_sec17_5 == 20040.0
    html = (ROOT / "templates" / "index.html").read_text(encoding="utf-8")
    assert "gstr2b_gstn_official.json" in html or "Official GSTN" in html


def test_readme_scorecard_mentions_official_cbic_and_gstn_schema():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Notification No. 38/2023-Central Tax" in readme
    assert "Notification No. 10/2023-Central Tax" in readme
    assert "data.docdata.b2b" in readme
    assert ".venv/bin/python -m pytest" in readme
