"""Deterministic unit tests verifying 100% alignment with demo_data/ground_truth.json."""

from __future__ import annotations

import json
import time
from datetime import date
from pathlib import Path

import pytest

from app.config import DEMO_INVOICES_DIR, GROUND_TRUTH_PATH
from app.models import InvoiceExtraction
from app.reconciler import normalize_invoice_no, reconcile_demo
from app.verifier import (
    try_tier0_qr_verification,
    verify_gstin_checksum,
    verify_invoice,
)


def _load_ground_truth() -> dict:
    return json.loads(Path(GROUND_TRUTH_PATH).read_text(encoding="utf-8"))


def test_tier0_qr_verification_invoice_01():
    img_bytes = (DEMO_INVOICES_DIR / "01_einvoice_valid_qr.png").read_bytes()
    t0 = time.perf_counter()
    ok, extraction, meta = try_tier0_qr_verification(img_bytes, filename="01_einvoice_valid_qr.png")
    elapsed_ms = (time.perf_counter() - t0) * 1000

    assert ok is True, f"Tier 0 QR verification failed: {meta}"
    assert extraction is not None
    assert meta.get("signature_valid") is True
    assert extraction.supplier_gstin == "29AAPFU0939F1ZR"
    assert extraction.buyer_gstin == "27AAACC1206D1ZG"
    assert extraction.invoice_no == "INV/26-27/101"
    assert extraction.invoice_date == "2026-11-12"
    assert extraction.total_value == 236000.0
    assert elapsed_ms < 2000

    report = verify_invoice(extraction, from_tier0=True, qr_metadata=meta)
    assert report.router_tier == "TIER_0_FAST_PATH"
    assert report.decision == "PASS"
    assert report.compliance_codes == []
    assert report.qr_verified is True


def test_gstin_mod36_diagnostics():
    ok, expected = verify_gstin_checksum("24AABCU9603R1ZY")
    assert ok is False
    assert expected == "24AABCU9603R1ZT"

    ok2, expected2 = verify_gstin_checksum("24AABCU9603R1ZT")
    assert ok2 is True
    assert expected2 == "24AABCU9603R1ZT"


@pytest.mark.parametrize(
    "filename",
    [
        "01_einvoice_valid_qr.png",
        "02_messy_scan_valid.png",
        "03_gst2_legacy_12pct.png",
        "04_bad_gstin_and_math.png",
        "05_rcm_domestic_gta.png",
        "06_rcm_foreign_saas.png",
    ],
)
def test_all_six_invoices_against_ground_truth(filename: str):
    gt = _load_ground_truth()
    spec = gt["invoices"][filename]
    fields = spec["expected_extracted_fields"]
    eval_ref = date.fromisoformat(gt["eval_reference_date"])

    extraction = InvoiceExtraction.model_validate(fields)
    from_tier0 = filename == "01_einvoice_valid_qr.png"
    qr_meta = {"signature_valid": True, "irn": fields.get("irn")} if from_tier0 else None

    report = verify_invoice(
        extraction,
        reference_date=eval_ref,
        from_tier0=from_tier0,
        qr_metadata=qr_meta,
    )

    assert report.router_tier == spec["expected_router_tier"]
    assert report.decision == spec["expected_decision"]
    assert set(report.compliance_codes) == set(spec["expected_compliance_codes"])

    if "escalate_from_tier" in spec:
        assert report.escalated_from == spec["escalate_from_tier"]
    if filename == "04_bad_gstin_and_math.png":
        assert report.expected_valid_supplier_gstin == fields["expected_valid_seller_gstin"]
        assert report.arithmetic_discrepancy == 150.0
    if filename == "05_rcm_domestic_gta.png":
        assert report.rcm_self_invoice_deadline == spec["rcm_self_invoice_deadline"]
        assert report.rcm_cash_liability == spec["rcm_tax_payable"]
        rcm_chk_05 = next(c for c in report.checks if c.check_id == "rcm_rule47a")
        assert rcm_chk_05.details["gstr3b_table"] == "Table 3.1(d) / ITC Table 4(A)(3)"
    if filename == "06_rcm_foreign_saas.png":
        assert report.rcm_self_invoice_deadline == spec["rcm_self_invoice_deadline"]
        assert report.rcm_cash_liability == spec["rcm_igst_payable"]
        rcm_chk_06 = next(c for c in report.checks if c.check_id == "rcm_rule47a")
        assert rcm_chk_06.details["gstr3b_table"] == "Table 3.1(d) / ITC Table 4(A)(2)"


def test_bitemporal_toggle_invoice_03():
    gt = _load_ground_truth()
    spec = gt["invoices"]["03_gst2_legacy_12pct.png"]
    extraction = InvoiceExtraction.model_validate(spec["expected_extracted_fields"])

    for eval_dt_str, expected in spec["bitemporal_evaluations"].items():
        report = verify_invoice(extraction, effective_date=date.fromisoformat(eval_dt_str))
        assert report.decision == expected["decision"], f"Failed for {eval_dt_str}"
        assert report.compliance_codes == expected["compliance_codes"], f"Failed for {eval_dt_str}"


def test_invoice_normalizer():
    assert normalize_invoice_no("INV/26/411") == normalize_invoice_no("INV-2026-411")
    assert normalize_invoice_no("0089") == normalize_invoice_no("89")
    assert normalize_invoice_no("FY26-27/104") == normalize_invoice_no("104")


def test_reconciliation_matches_ground_truth():
    gt = _load_ground_truth()
    expected = gt["reconciliation_summary"]
    report = reconcile_demo()

    assert report.pr_row_count == expected["purchase_register_rows"]
    assert report.gstr2b_row_count == expected["gstr2b_rows"]
    assert report.bucket_counts == expected["buckets"]
    assert report.drc01c_triggered is True
    assert report.itc_at_risk_bucket3 == 207000.0
    assert report.blocked_itc_sec17_5 == 20040.0
    assert report.rcm_table_4a3_tax == 2400.0

    b3_invs = {r.pr_invoice_no for r in report.rows if r.bucket == "BUCKET_3_MISSING_IN_2B"}
    assert "OLD/26/0112" in b3_invs
    assert "LR-2026-8841" not in b3_invs
    old_row = next(r for r in report.rows if r.pr_invoice_no == "OLD/26/0112")
    assert "RULE_37_180DAY_REVERSAL" in old_row.flags

    b4_invs = {
        (r.pr_invoice_no or r.gstr2b_invoice_no)
        for r in report.rows
        if r.bucket == "BUCKET_4_COMPLIANCE"
    }
    assert b4_invs == set(expected["bucket_4_invoices"])

    rcm_invs = {r.pr_invoice_no for r in report.rows if r.bucket == "RCM_EXCLUDED"}
    assert rcm_invs == set(expected["rcm_excluded_invoices"])
    gta_rcm_row = next(r for r in report.rows if r.pr_invoice_no == "LR-2026-8841")
    assert "Table 4(A)(3)" in gta_rcm_row.note

    # Foreign SaaS RCM row in PR uses Table 4(A)(2) note while keeping rcm_table_4a3_tax field intact
    from app.reconciler import reconcile_datasets

    imp_pr = (
        "supplier_gstin,supplier_name,doc_type,invoice_no,invoice_date,taxable_value,cgst,sgst,igst,total_value,hsn_code,category,days_unpaid,rcm_applicable\n"
        "UNREGISTERED,CloudVector Inc.,INV,CV-US-2026-1210,2026-12-10,86000.0,0.0,0.0,15480.0,86000.0,998314,saas,8,Y\n"
    )
    imp_rep = reconcile_datasets(imp_pr, '{"gstin":"27AAACC1206D1ZG","return_period":"112026","records":[]}')
    assert imp_rep.rcm_table_4a3_tax == 15480.0
    assert "Table 4(A)(2)" in imp_rep.rows[0].note


def test_generic_gst_rate_watch_flag():
    from app.reconciler import reconcile_datasets

    pr_csv = (
        "supplier_gstin,supplier_name,doc_type,invoice_no,invoice_date,taxable_value,cgst,sgst,igst,total_value,hsn_code,category,days_unpaid,rcm_applicable\n"
        "27AAACS8577K1ZP,Vendor A,INV,GENERIC-12-001,2026-11-10,100000.0,6000.0,6000.0,0.0,112000.0,392690,polymers,10,N\n"
        "27AAACS8577K1ZP,Vendor A,INV,PRE-REFORM-12,2025-09-15,100000.0,6000.0,6000.0,0.0,112000.0,392690,polymers,10,N\n"
        "27AAACS8577K1ZP,Vendor A,INV,VALID-18-001,2026-11-10,100000.0,9000.0,9000.0,0.0,118000.0,392690,polymers,10,N\n"
    )
    g2b_json = json.dumps(
        {
            "gstin": "27AAACC1206D1ZG",
            "return_period": "112026",
            "records": [
                {
                    "supplier_gstin": "27AAACS8577K1ZP",
                    "supplier_name": "Vendor A",
                    "doc_type": "INV",
                    "invoice_no": "GENERIC-12-001",
                    "invoice_date": "2026-11-10",
                    "taxable_value": 100000.0,
                    "cgst": 6000.0,
                    "sgst": 6000.0,
                    "igst": 0.0,
                    "total_value": 112000.0,
                    "itc_available": True,
                    "ims_status": "ACCEPT",
                    "ims_pending_periods": 0,
                },
                {
                    "supplier_gstin": "27AAACS8577K1ZP",
                    "supplier_name": "Vendor A",
                    "doc_type": "INV",
                    "invoice_no": "PRE-REFORM-12",
                    "invoice_date": "2025-09-15",
                    "taxable_value": 100000.0,
                    "cgst": 6000.0,
                    "sgst": 6000.0,
                    "igst": 0.0,
                    "total_value": 112000.0,
                    "itc_available": True,
                    "ims_status": "ACCEPT",
                    "ims_pending_periods": 0,
                },
            ],
        }
    )
    report = reconcile_datasets(pr_csv, g2b_json)
    by_inv = {r.pr_invoice_no: r for r in report.rows}
    assert "GST2_LEGACY_12PCT_WATCH" in by_inv["GENERIC-12-001"].flags
    assert "GST2_LEGACY_12PCT_WATCH" not in by_inv["PRE-REFORM-12"].flags
    assert "GST2_LEGACY_12PCT_WATCH" not in by_inv["VALID-18-001"].flags


def test_extractor_retries_and_pdf_document_block(monkeypatch):
    from types import SimpleNamespace
    import app.gemini_extractor as ext_mod

    class FakeStatusError(Exception):
        def __init__(self, msg: str, status_code: int):
            super().__init__(msg)
            self.status_code = status_code

    valid_json = InvoiceExtraction(
        supplier_gstin="29AAPFU0939F1ZR",
        supplier_name="Test Vendor",
        invoice_no="INV-PDF-1",
        invoice_date="2026-11-12",
        taxable_value=100.0,
        gst_rate=18.0,
        igst=18.0,
        total_value=118.0,
    ).model_dump_json()

    calls: list[dict] = []

    class FakeClient:
        class interactions:
            @staticmethod
            def create(**kwargs):
                calls.append(kwargs)
                if len(calls) == 1:
                    raise FakeStatusError("rate limited", 429)
                if len(calls) == 2:
                    raise FakeStatusError("unavailable", 503)
                return SimpleNamespace(output_text=valid_json, usage=SimpleNamespace(total_tokens=42))

    monkeypatch.setattr(ext_mod, "_get_client", lambda api_key=None: FakeClient())
    extraction, _, tokens = ext_mod.extract_invoice_with_gemini(
        b"%PDF-1.4 fake",
        filename="sample.pdf",
        mime_type="application/pdf",
        max_retries=3,
        base_delay=0.0,
    )
    assert len(calls) == 3
    assert calls[-1]["store"] is False
    assert calls[-1]["input"][1]["type"] == "document"
    assert calls[-1]["input"][1]["mime_type"] == "application/pdf"
    assert extraction.invoice_no == "INV-PDF-1"
    assert tokens == 42

    # Non-retryable 400 fails immediately without retrying
    calls_400: list[dict] = []

    class Fake400Client:
        class interactions:
            @staticmethod
            def create(**kwargs):
                calls_400.append(kwargs)
                raise FakeStatusError("bad request", 400)

    monkeypatch.setattr(ext_mod, "_get_client", lambda api_key=None: Fake400Client())
    with pytest.raises(FakeStatusError):
        ext_mod.extract_invoice_with_gemini(
            b"bad",
            filename="bad.png",
            mime_type="image/png",
            max_retries=3,
            base_delay=0.0,
        )
    assert len(calls_400) == 1


def test_agent_retry_and_final_synthesis_fallback(monkeypatch):
    from types import SimpleNamespace
    import app.gemini_agent as agent_mod

    class FakeRateLimitError(Exception):
        status_code = 429

    calls: list[dict] = []
    emitted: list[tuple[str, dict]] = []

    def _emit(event_name: str, data: dict) -> None:
        emitted.append((event_name, data))

    def _make_fc_stream(turn_idx: int):
        return [
            SimpleNamespace(event_type="interaction.created", interaction=SimpleNamespace(id=f"int_{turn_idx}")),
            SimpleNamespace(
                event_type="step.start",
                index=0,
                step=SimpleNamespace(
                    type="function_call",
                    id=f"call_{turn_idx}",
                    name="check_bitemporal_gst_slab",
                    arguments={"gst_rate": 12, "effective_date": "2026-11-10"},
                ),
            ),
            SimpleNamespace(event_type="step.stop", index=0),
            SimpleNamespace(
                event_type="interaction.completed",
                interaction=SimpleNamespace(id=f"int_{turn_idx}", usage=SimpleNamespace(total_tokens=10)),
            ),
        ]

    def _make_synth_stream():
        return [
            SimpleNamespace(event_type="interaction.created", interaction=SimpleNamespace(id="int_synth")),
            SimpleNamespace(
                event_type="step.delta",
                index=0,
                delta=SimpleNamespace(type="text", text="## Final Synthesized Reply\nAll figures verified."),
            ),
            SimpleNamespace(
                event_type="interaction.completed",
                interaction=SimpleNamespace(id="int_synth", usage=SimpleNamespace(total_tokens=25)),
            ),
        ]

    class FakeGenaiClient:
        def __init__(self, api_key: str):
            self.interactions = self

        def create(self, **kwargs):
            calls.append(kwargs)
            # First attempt triggers 429 retry
            if len(calls) == 1:
                raise FakeRateLimitError("Too many requests")
            # Next 6 turns keep calling a tool with empty markdown
            if len(calls) <= 7:
                return _make_fc_stream(len(calls))
            # Final synthesis call must omit tools
            assert "tools" not in kwargs
            return _make_synth_stream()

    monkeypatch.setattr(agent_mod, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(agent_mod.genai, "Client", FakeGenaiClient)
    monkeypatch.setattr(agent_mod.db, "save_resolution", lambda res: None)

    resolution = agent_mod._run_agent_stream_sync(
        target_type="invoice",
        target_id="aud_test",
        artifact_type="vendor_email",
        emit=_emit,
        base_delay=0.0,
    )

    assert len(calls) == 8  # 1 failed (429) + 6 tool turns + 1 final no-tool synthesis
    assert any(ev == "status" and data.get("retrying") is True for ev, data in emitted)
    assert "Final Synthesized Reply" in resolution.markdown_output
    assert resolution.tokens_used == 85

    # Final synthesis payload MUST validate against the real google-genai Interactions SDK schema
    from google.genai._gaos.models.createinteraction import CreateInteractionRequestBody
    from pydantic import TypeAdapter

    synth_call = calls[-1]
    assert synth_call["input"][-1]["type"] == "user_input"
    TypeAdapter(CreateInteractionRequestBody).validate_python(synth_call)


def test_google_search_step_start_pydantic_args_and_demo_ifscs():
    from types import SimpleNamespace
    from app import gemini_agent

    # GoogleSearchCallStep.arguments is a Pydantic object (not a dict) in google-genai >= 3.x
    step_obj = SimpleNamespace(
        type="google_search_call",
        arguments=SimpleNamespace(queries=["CBIC Rule 88D DRC-01C notification"]),
    )
    queries, citations = gemini_agent._extract_search_citations(step_obj)
    assert queries == ["CBIC Rule 88D DRC-01C notification"]
    assert citations == []

    # Vendor remittance IFSCs match printed invoices 03 and 04
    assert "KKBK0000642" in gemini_agent.DEMO_VENDOR_CONTACTS["03_gst2_legacy_12pct.png"]["remittance_note"]
    assert "SBIN0004129" in gemini_agent.DEMO_VENDOR_CONTACTS["04_bad_gstin_and_math.png"]["remittance_note"]
