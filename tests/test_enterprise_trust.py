"""Tests for Enterprise Trust & CA Audit Pack layer:
(a) DPDP PII Shield masking & exact local re-hydration (unit + mocked agent stream)
(b) Maker-Checker RBAC (403 for junior_associate on approve/rollback, 200 for partner_ca)
(c) SHA-256 tamper-evident policy hash chain & record digests
(d) One-click .zip CA Audit Pack export for invoices and reconciliations
"""

from __future__ import annotations

import asyncio
import io
import json
import os
import tempfile
import uuid
import zipfile
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

import app.config as cfg
import app.db as db_mod
from app import gemini_agent, policy_engine
from app.models import (
    DecisionGateScore,
    HsnRateOverride,
    PolicyPatch,
)
from app.privacy import DPDPShield


def _make_isolated_client() -> TestClient:
    tmp_db = Path(tempfile.gettempdir()) / f"finaudit_trust_test_{os.getpid()}_{uuid.uuid4().hex[:6]}.db"
    os.environ["FINAUDIT_DB_PATH"] = str(tmp_db)
    cfg.DB_PATH = str(tmp_db)
    db_mod.DB_PATH = str(tmp_db)
    db_mod.init_db()
    from app.main import app

    return TestClient(app)


def test_dpdp_shield_masks_pii_preserves_corporate_gstin_and_rehydrates():
    shield = DPDPShield(region="asia-south1")
    sample = (
        "Corp GSTIN: 27AAACC1206D1ZG | Firm GSTIN: 29AAPFU0939F1ZR | "
        "Proprietor GSTIN: 27ABCPK8841M1Z2 | PAN: ABCDE1234F | "
        "Mobile: +91-98450-11204 | Alt: 9822044190 | "
        "Email: r.sharma@unitechhydraulics.in | "
        "Bank A/c: 30981234567890 | IFSC: SBIN0004120 | "
        "Amount: 82750.00 | EWay: 181492038471 | Date: 2026-11-20"
    )
    masked = shield.mask_text(sample)

    # Corporate (C) & Firm (F) GSTINs must remain untouched for deterministic tax checks
    assert "27AAACC1206D1ZG" in masked
    assert "29AAPFU0939F1ZR" in masked
    # Non-PII numbers must remain untouched
    assert "82750.00" in masked
    assert "181492038471" in masked
    assert "2026-11-20" in masked

    # Personal PII & sole-proprietor PAN segment must be masked
    assert "ABCPK8841M" not in masked
    assert "27<PAN_1>1Z2" in masked
    assert "ABCDE1234F" not in masked
    assert "<PAN_2>" in masked
    assert "+91-98450-11204" not in masked
    assert "9822044190" not in masked
    assert "<PHONE_1>" in masked and "<PHONE_2>" in masked
    assert "r.sharma@unitechhydraulics.in" not in masked
    assert "<EMAIL_1>" in masked
    assert "30981234567890" not in masked
    assert "SBIN0004120" not in masked
    assert "<BANK_1>" in masked and "<BANK_2>" in masked

    # Exact local round-trip re-hydration
    assert shield.rehydrate(masked) == sample

    # Streaming split-token re-hydration
    out1, hb = shield.stream_rehydrate_chunk("To: <EM", "")
    out2, hb = shield.stream_rehydrate_chunk("AIL_1>, PAN: <PA", hb)
    out3, hb = shield.stream_rehydrate_chunk("N_1>.", hb)
    assert hb == ""
    assert out1 + out2 + out3 == "To: r.sharma@unitechhydraulics.in, PAN: ABCPK8841M."

    meta = shield.metadata()
    assert meta["enabled"] is True
    assert meta["masked_count"] == 7
    assert meta["counts_by_type"] == {"EMAIL": 1, "PAN": 2, "BANK": 2, "PHONE": 2}
    # Metadata must never expose raw values
    meta_json = json.dumps(meta)
    assert "ABCPK8841M" not in meta_json
    assert "r.sharma@unitechhydraulics.in" not in meta_json


def test_agent_masks_outbound_tool_payload_and_rehydrates_deliverable(monkeypatch):
    client = _make_isolated_client()
    aud = client.post("/api/invoices/audit-demo/01_einvoice_valid_qr.png").json()["audit"]
    audit_id = aud["audit_id"]

    monkeypatch.setattr(gemini_agent, "GEMINI_API_KEY", "test-key")
    captured_inputs: list[str] = []
    turn_counter = 0

    class FakeAgentClient:
        def __init__(self, api_key: str):
            self.interactions = self

        def create(self, **kwargs):
            nonlocal turn_counter
            turn_counter += 1
            captured_inputs.append(json.dumps(kwargs.get("input", "")))
            if turn_counter == 1:
                return iter(
                    [
                        SimpleNamespace(
                            event_type="step.start",
                            index=0,
                            step=SimpleNamespace(
                                type="function_call",
                                id="call_1",
                                name="get_invoice_audit_details",
                                arguments={"audit_id": audit_id},
                            ),
                        ),
                        SimpleNamespace(event_type="step.stop", index=0),
                        SimpleNamespace(
                            event_type="interaction.completed",
                            interaction=SimpleNamespace(id="int_1", usage=SimpleNamespace(total_tokens=20)),
                        ),
                    ]
                )
            return iter(
                [
                    SimpleNamespace(
                        event_type="step.delta",
                        index=0,
                        delta=SimpleNamespace(
                            type="text",
                            text="To: <EMAIL_1>\nPhone: <PHONE_1>\nRemit: <BANK_1> / <BANK_2>",
                        ),
                    ),
                    SimpleNamespace(
                        event_type="interaction.completed",
                        interaction=SimpleNamespace(id="int_2", usage=SimpleNamespace(total_tokens=30)),
                    ),
                ]
            )

    monkeypatch.setattr(gemini_agent.genai, "Client", FakeAgentClient)
    res = asyncio.run(
        gemini_agent.run_investigation(
            target_type="invoice",
            target_id=audit_id,
            artifact_type="vendor_email",
            dpdp_shield=True,
        )
    )

    outbound_blob = "\n".join(captured_inputs)
    # Raw vendor email/phone/bank/IFSC must NEVER leave the server
    assert "ar.desk@vanguardcompute.in" not in outbound_blob
    assert "+91-98450-11204" not in outbound_blob
    assert "50200048192834" not in outbound_blob
    assert "HDFC0001204" not in outbound_blob
    assert "<EMAIL_1>" in outbound_blob
    assert "<PHONE_1>" in outbound_blob
    assert "<BANK_1>" in outbound_blob

    # Final deliverable MUST be locally re-hydrated for the CA
    assert "ar.desk@vanguardcompute.in" in res.markdown_output
    assert "+91-98450-11204" in res.markdown_output
    assert "50200048192834" in res.markdown_output
    assert "HDFC0001204" in res.markdown_output
    assert res.dpdp_shield_enabled is True
    assert res.pii_masked_count >= 4
    assert "<EMAIL_1>" in res.redacted_payload_preview


def test_maker_checker_rbac_and_sha256_policy_hash_chain(monkeypatch):
    client = _make_isolated_client()

    # Baseline v1.0 has valid genesis hash chain
    h = client.get("/health").json()
    assert h["policy_chain_valid"] is True
    assert h["dpdp_default"] is True

    # Missing or empty X-FinAudit-Role header defaults to junior_associate (least privilege)
    aud_no_hdr = client.post("/api/invoices/audit-demo/01_einvoice_valid_qr.png")
    assert aud_no_hdr.status_code == 200
    assert aud_no_hdr.json()["audit"]["actor_role"] == "junior_associate"

    aud_empty_hdr = client.post(
        "/api/invoices/audit-demo/01_einvoice_valid_qr.png",
        headers={"X-FinAudit-Role": "   "},
    )
    assert aud_empty_hdr.status_code == 200
    assert aud_empty_hdr.json()["audit"]["actor_role"] == "junior_associate"

    # Junior associate can audit and reconcile normally
    aud_res = client.post(
        "/api/invoices/audit-demo/01_einvoice_valid_qr.png",
        headers={"X-FinAudit-Role": "junior_associate"},
    )
    assert aud_res.status_code == 200
    aud = aud_res.json()["audit"]
    assert aud["actor_role"] == "junior_associate"
    assert len(aud["record_sha256"]) == 64
    assert len(aud["policy_sha256"]) == 64

    recon_res = client.post(
        "/api/reconcile/demo",
        headers={"X-FinAudit-Role": "junior_associate"},
    )
    assert recon_res.status_code == 200
    assert recon_res.json()["reconciliation"]["actor_role"] == "junior_associate"

    # Stub policy gate/parser
    pass_gate = DecisionGateScore(
        model_used="gemini-decision-2",
        fits_parameter_schema=0.99,
        fits_confidence=0.99,
        has_explicit_effective_date=0.99,
        date_confidence=0.99,
        is_binding_notification=0.97,
        binding_confidence=0.97,
        gate_passed=True,
        block_reasons=[],
    )
    patch1 = PolicyPatch(
        classification="EXECUTABLE_POLICY_DIFF",
        title="HSN 392690 Relief",
        notification_ref="09/2026-CT(Rate)",
        effective_from="2025-09-22",
        effective_to="2026-12-31",
        hsn_rate_overrides_upsert=[
            HsnRateOverride(hsn_prefix="392690", allowed_rates=[12.0, 18.0], effective_from="2025-09-22")
        ],
    )
    patch2 = PolicyPatch(
        classification="EXECUTABLE_POLICY_DIFF",
        title="HSN 820750 Cut",
        notification_ref="14/2026-CT(Rate)",
        effective_from="2026-11-15",
        hsn_rate_overrides_upsert=[
            HsnRateOverride(hsn_prefix="820750", allowed_rates=[5.0], effective_from="2026-11-15")
        ],
    )
    monkeypatch.setattr(policy_engine, "run_decision_gate", lambda txt: (pass_gate.model_copy(deep=True), 0))
    monkeypatch.setattr(policy_engine, "parse_circular_with_neon", lambda txt: (patch1.model_copy(deep=True), 10))

    # Junior associate CAN stage circulars
    stage1 = client.post(
        "/api/policy/ingest",
        json={"fixture_id": "fixture_unlock_392690"},
        headers={"X-FinAudit-Role": "junior_associate"},
    )
    assert stage1.status_code == 200
    prop1_id = stage1.json()["proposal"]["proposal_id"]

    # Missing/empty/junior_associate header CANNOT approve, reject, or roll back (HTTP 403)
    for hdrs in [{}, {"X-FinAudit-Role": ""}, {"X-FinAudit-Role": "junior_associate"}]:
        deny_app = client.post(
            f"/api/policy/proposals/{prop1_id}/approve",
            json={"reviewer_name": "Jr Assoc", "reviewer_note": "Self approve"},
            headers=hdrs,
        )
        assert deny_app.status_code == 403
        assert "Maker-Checker Violation: Partner CA sign-off required" in deny_app.json()["detail"]

        deny_rej = client.post(
            f"/api/policy/proposals/{prop1_id}/reject",
            json={"reviewer_name": "Jr Assoc", "reviewer_note": "Self reject"},
            headers=hdrs,
        )
        assert deny_rej.status_code == 403
        assert "Maker-Checker Violation: Partner CA sign-off required" in deny_rej.json()["detail"]

        deny_rb = client.post(
            "/api/policy/rollback/v1.0",
            json={"reevaluate_open_audits": True},
            headers=hdrs,
        )
        assert deny_rb.status_code == 403
        assert "Maker-Checker Violation: Partner CA sign-off required" in deny_rb.json()["detail"]

        deny_put = client.put(
            f"/api/policy/proposals/{prop1_id}",
            json=patch1.model_dump(),
            headers=hdrs,
        )
        assert deny_put.status_code == 403
        assert "Maker-Checker Violation: Partner CA sign-off required" in deny_put.json()["detail"]

    # Partner CA CAN update a PENDING staged proposal patch
    ok_put = client.put(
        f"/api/policy/proposals/{prop1_id}",
        json=patch1.model_dump(),
        headers={"X-FinAudit-Role": "partner_ca"},
    )
    assert ok_put.status_code == 200

    # Partner CA CAN approve v1.1 and v1.2, building a valid SHA-256 hash chain
    app1 = client.post(
        f"/api/policy/proposals/{prop1_id}/approve",
        json={"reviewer_name": "CA Meera Nair", "reviewer_note": "Partner verified"},
        headers={"X-FinAudit-Role": "partner_ca"},
    )
    assert app1.status_code == 200
    v11 = app1.json()["policy_version"]
    assert v11["version_id"] == "v1.1"
    assert v11["actor_role"] == "partner_ca"
    assert v11["approver_name"] == "CA Meera Nair"

    monkeypatch.setattr(policy_engine, "parse_circular_with_neon", lambda txt: (patch2.model_copy(deep=True), 10))
    prop2_id = client.post("/api/policy/ingest", json={"fixture_id": "fixture_tighten_820750"}).json()["proposal"]["proposal_id"]
    app2 = client.post(
        f"/api/policy/proposals/{prop2_id}/approve",
        json={"reviewer_name": "CA Meera Nair", "reviewer_note": "Partner verified v1.2"},
        headers={"X-FinAudit-Role": "partner_ca"},
    )
    assert app2.status_code == 200
    v12 = app2.json()["policy_version"]
    assert v12["version_id"] == "v1.2"

    versions = db_mod.list_policy_versions()
    by_id = {v.version_id: v for v in versions}
    assert by_id["v1.0"].prev_policy_sha256 == db_mod.GENESIS_HASH
    assert by_id["v1.1"].prev_policy_sha256 == by_id["v1.0"].record_sha256
    assert by_id["v1.2"].prev_policy_sha256 == by_id["v1.1"].record_sha256

    ok, errs = db_mod.verify_policy_hash_chain(versions)
    assert ok is True and errs == []

    # Tampering with a historical version breaks chain verification
    tampered = [v.model_copy(deep=True) for v in versions]
    for tv in tampered:
        if tv.version_id == "v1.1":
            tv.title = "TAMPERED"
    ok_bad, errs_bad = db_mod.verify_policy_hash_chain(tampered)
    assert ok_bad is False and any("v1.1" in e for e in errs_bad)

    # Partner CA CAN roll back to v1.0
    rb = client.post(
        "/api/policy/rollback/v1.0",
        json={"reevaluate_open_audits": True},
        headers={"X-FinAudit-Role": "partner_ca"},
    )
    assert rb.status_code == 200
    assert rb.json()["policy_version"]["version_id"] == "v1.0"

    # Partner CA CAN reject a staged proposal
    prop3_id = client.post("/api/policy/ingest", json={"fixture_id": "fixture_tighten_820750"}).json()["proposal"]["proposal_id"]
    ok_rej = client.post(
        f"/api/policy/proposals/{prop3_id}/reject",
        json={"reviewer_name": "CA Meera Nair", "reviewer_note": "Rejected after review"},
        headers={"X-FinAudit-Role": "partner_ca"},
    )
    assert ok_rej.status_code == 200
    assert ok_rej.json()["proposal"]["status"] == "REJECTED"


def test_ca_audit_pack_zip_export_for_invoice_and_reconciliation():
    client = _make_isolated_client()
    aud = client.post("/api/invoices/audit-demo/01_einvoice_valid_qr.png").json()["audit"]
    recon = client.post("/api/reconcile/demo").json()["reconciliation"]

    # 1. Invoice Audit Pack
    r_inv = client.get(f"/api/invoices/{aud['audit_id']}/audit-pack")
    assert r_inv.status_code == 200
    assert r_inv.headers["content-type"] == "application/zip"
    assert ".zip" in r_inv.headers["content-disposition"]
    with zipfile.ZipFile(io.BytesIO(r_inv.content), "r") as zf:
        names = set(zf.namelist())
        assert names == {"audit_report.html", "deliverable.md", "verification_certificate.json"}
        html_doc = zf.read("audit_report.html").decode("utf-8")
        md_doc = zf.read("deliverable.md").decode("utf-8")
        cert = json.loads(zf.read("verification_certificate.json").decode("utf-8"))
        assert "CA Audit Certificate" in html_doc
        assert "Print / Save as PDF" in html_doc
        assert aud["record_sha256"] in html_doc
        assert "INV/26-27/101" in md_doc
        assert cert["policy_version_id"] == "v1.0"
        assert cert["record_sha256"] == aud["record_sha256"]
        assert cert["policy_chain_valid"] is True
        assert cert["prev_policy_sha256"] == db_mod.GENESIS_HASH

    # 2. Reconciliation Audit Pack
    r_rec = client.get(f"/api/reconciliation/{recon['run_id']}/audit-pack")
    assert r_rec.status_code == 200
    assert r_rec.headers["content-type"] == "application/zip"
    with zipfile.ZipFile(io.BytesIO(r_rec.content), "r") as zf:
        names = set(zf.namelist())
        assert names == {"audit_report.html", "deliverable.md", "verification_certificate.json"}
        cert = json.loads(zf.read("verification_certificate.json").decode("utf-8"))
        assert cert["certificate_type"] == "FINAUDIT_RECONCILIATION_AUDIT_CERTIFICATE"
        assert cert["run_id"] == recon["run_id"]
        assert cert["record_sha256"] == recon["record_sha256"]
        assert cert["policy_chain_valid"] is True

    # 3. Missing ID returns 404
    assert client.get("/api/invoices/does_not_exist/audit-pack").status_code == 404
    assert client.get("/api/reconciliation/does_not_exist/audit-pack").status_code == 404


def test_health_policy_state_and_frontend_security_contracts():
    from datetime import datetime, timezone
    from app.models import AgentResolution

    client = _make_isolated_client()

    # 1. /health reports decision_model, valid hash chain, and DPDP default
    health = client.get("/health")
    assert health.status_code == 200
    h_json = health.json()
    assert bool(h_json.get("decision_model"))
    assert h_json["policy_chain_valid"] is True
    assert h_json["dpdp_default"] is True

    # 2. /api/policy/state returns full state + kpis
    ps = client.get("/api/policy/state")
    assert ps.status_code == 200
    ps_json = ps.json()
    for key in ("active_policy", "versions", "proposals", "fixtures", "decision_model", "kpis"):
        assert key in ps_json
    assert ps_json["decision_model"] == h_json["decision_model"]

    # 3. Saved invoice resolution persists DPDP pill count & redacted_payload_preview
    aud = client.post("/api/invoices/audit-demo/01_einvoice_valid_qr.png").json()["audit"]
    audit_id = aud["audit_id"]
    preview_json = '[{"stage":"get_invoice_audit_details","email":"<EMAIL_1>"}]'
    db_mod.save_resolution(
        AgentResolution(
            resolution_id="res_dpdp_proof_1",
            target_type="invoice",
            target_id=audit_id,
            artifact_type="vendor_email",
            model_used="gemini-4-neon",
            markdown_output="## Saved DPDP Proof",
            dpdp_shield_enabled=True,
            pii_masked_count=3,
            pii_counts_by_type={"EMAIL": 1, "PHONE": 1, "BANK": 1},
            redacted_payload_preview=preview_json,
            created_at=datetime.now(timezone.utc).isoformat(),
        )
    )
    res_list = client.get(f"/api/agent/resolutions/invoice/{audit_id}")
    assert res_list.status_code == 200
    saved = res_list.json()[0]
    assert saved["dpdp_shield_enabled"] is True
    assert saved["pii_masked_count"] == 3
    assert saved["redacted_payload_preview"] == preview_json

    home_html = client.get("/").text
    assert "res_dpdp_proof_1" in home_html
    assert r"\u003cEMAIL_1\u003e" in home_html
    assert "<EMAIL_1>" not in home_html

    # 4. Frontend static/app.js preserves required security & state-isolation contracts
    app_js = (Path(cfg.ROOT_DIR) / "static" / "app.js").read_text(encoding="utf-8")
    assert "activeRole: 'partner_ca'" in app_js
    assert "function isSafeHttpUrl(" in app_js
    assert "function sanitizeHtml(" in app_js
    assert "redacted_payload_preview" in app_js
    assert "curRes.target_id !== r.run_id" in app_js
    assert "CBIC-domain citation" in app_js
    assert "CBIC-domain source" not in app_js


def test_audit_pack_flags_stale_deliverable_after_policy_rollback(monkeypatch):
    from datetime import datetime, timezone
    from app.models import AgentResolution

    client = _make_isolated_client()

    monkeypatch.setattr(
        policy_engine,
        "run_decision_gate",
        lambda _text: (
            DecisionGateScore(
                model_used="gemini-decision-2",
                fits_parameter_schema=0.97,
                fits_confidence=0.95,
                has_explicit_effective_date=0.99,
                date_confidence=0.98,
                is_binding_notification=0.98,
                binding_confidence=0.96,
                gate_passed=True,
                block_reasons=[],
            ),
            0,
        ),
    )
    monkeypatch.setattr(
        policy_engine,
        "parse_circular_with_neon",
        lambda _text: (
            PolicyPatch(
                classification="EXECUTABLE_POLICY_DIFF",
                title="HSN 392690 Transitional 12% Relief",
                notification_ref="CBIC-TEST-STALE-01",
                effective_from="2025-09-22",
                summary="Allow 12% and 18% for HSN 392690.",
                hsn_rate_overrides_upsert=[
                    HsnRateOverride(
                        hsn_prefix="392690",
                        allowed_rates=[12.0, 18.0],
                        effective_from="2025-09-22",
                        description="Transitional 12% relief",
                    )
                ],
            ),
            100,
        ),
    )

    aud = client.post("/api/invoices/audit-demo/01_einvoice_valid_qr.png").json()["audit"]
    audit_id = aud["audit_id"]
    client.post("/api/reconcile/demo")

    prop = client.post("/api/policy/ingest", json={"fixture_id": "fixture_unlock_392690"}).json()["proposal"]
    app_resp = client.post(
        f"/api/policy/proposals/{prop['proposal_id']}/approve",
        json={"reviewer_name": "CA R. Sharma", "reviewer_note": "Approve v1.1", "reevaluate_open_audits": True},
        headers={"X-FinAudit-Role": "partner_ca"},
    )
    assert app_resp.status_code == 200
    assert app_resp.json()["policy_version"]["version_id"] == "v1.1"
    recon_v11_id = app_resp.json()["recon"]["run_id"]

    now_iso = datetime.now(timezone.utc).isoformat()
    db_mod.save_resolution(
        AgentResolution(
            resolution_id="res_inv_v11",
            target_type="invoice",
            target_id=audit_id,
            artifact_type="vendor_email",
            model_used="gemini-4-neon",
            markdown_output="## Invoice Draft under Policy v1.1\n\nCompliant under transitional relief.",
            policy_version_id="v1.1",
            created_at=now_iso,
        )
    )
    db_mod.save_resolution(
        AgentResolution(
            resolution_id="res_recon_v11",
            target_type="reconciliation",
            target_id=recon_v11_id,
            artifact_type="drc01c_reply",
            model_used="gemini-4-neon",
            markdown_output="## DRC-01C Reply under Policy v1.1\n\nFiled referencing transitional relief.",
            policy_version_id="v1.1",
            created_at=now_iso,
        )
    )

    # Under v1.1, the invoice Audit Pack matches cleanly (not stale)
    r_fresh = client.get(f"/api/invoices/{audit_id}/audit-pack")
    assert r_fresh.status_code == 200
    with zipfile.ZipFile(io.BytesIO(r_fresh.content), "r") as zf:
        cert = json.loads(zf.read("verification_certificate.json").decode("utf-8"))
        assert cert["policy_version_id"] == "v1.1"
        assert cert["deliverable_stale"] is False
        assert cert["has_current_ai_deliverable"] is True
        assert cert["has_ai_deliverable"] is True
        assert cert["deliverable_policy_version_id"] == "v1.1"
        assert "STALE POLICY WARNING" not in zf.read("deliverable.md").decode("utf-8")
        assert "STALE POLICY WARNING" not in zf.read("audit_report.html").decode("utf-8")

    # Roll back v1.1 -> v1.0
    rb = client.post(
        "/api/policy/rollback/v1.0",
        json={"reevaluate_open_audits": True},
        headers={"X-FinAudit-Role": "partner_ca"},
    )
    assert rb.status_code == 200
    rb_recon_id = rb.json()["recon"]["run_id"]

    # Both invoice and reconciliation Audit Packs must flag the v1.1 draft as stale
    r_inv_stale = client.get(f"/api/invoices/{audit_id}/audit-pack")
    assert r_inv_stale.status_code == 200
    with zipfile.ZipFile(io.BytesIO(r_inv_stale.content), "r") as zf:
        cert = json.loads(zf.read("verification_certificate.json").decode("utf-8"))
        md_doc = zf.read("deliverable.md").decode("utf-8")
        html_doc = zf.read("audit_report.html").decode("utf-8")
        assert cert["policy_version_id"] == "v1.0"
        assert cert["deliverable_stale"] is True
        assert cert["has_current_ai_deliverable"] is False
        assert cert["has_ai_deliverable"] is False
        assert cert["deliverable_policy_version_id"] == "v1.1"
        assert "STALE POLICY WARNING" in md_doc
        assert "STALE POLICY WARNING" in html_doc

    r_rec_stale = client.get(f"/api/reconciliation/{rb_recon_id}/audit-pack")
    assert r_rec_stale.status_code == 200
    with zipfile.ZipFile(io.BytesIO(r_rec_stale.content), "r") as zf:
        cert = json.loads(zf.read("verification_certificate.json").decode("utf-8"))
        md_doc = zf.read("deliverable.md").decode("utf-8")
        html_doc = zf.read("audit_report.html").decode("utf-8")
        assert cert["policy_version_id"] == "v1.0"
        assert cert["deliverable_stale"] is True
        assert cert["has_current_ai_deliverable"] is False
        assert cert["has_ai_deliverable"] is False
        assert cert["deliverable_policy_version_id"] == "v1.1"
        assert "STALE POLICY WARNING" in md_doc
        assert "STALE POLICY WARNING" in html_doc

    # Uploading a different custom dataset must NOT inherit the old sample dataset's stale draft
    custom_csv = (
        "supplier_gstin,supplier_name,doc_type,invoice_no,invoice_date,taxable_value,cgst,sgst,igst,total_value,hsn_code,category,days_unpaid,rcm_applicable\n"
        "29AAPFU0939F1ZR,Custom Ltd,INV,CUST-1,2026-11-12,1000,0,0,180,1180,847130,custom,0,N\n"
    ).encode("utf-8")
    custom_2b = json.dumps({"gstin": "27AAACC1206D1ZG", "return_period": "112026", "records": []}).encode("utf-8")
    up_custom = client.post(
        "/api/reconcile/upload",
        files={
            "purchase_register": ("my_pr.csv", custom_csv, "text/csv"),
            "gstr2b": ("my_2b.json", custom_2b, "application/json"),
        },
    )
    assert up_custom.status_code == 200
    custom_run_id = up_custom.json()["reconciliation"]["run_id"]
    r_custom_pack = client.get(f"/api/reconciliation/{custom_run_id}/audit-pack")
    assert r_custom_pack.status_code == 200
    with zipfile.ZipFile(io.BytesIO(r_custom_pack.content), "r") as zf:
        c_cert = json.loads(zf.read("verification_certificate.json").decode("utf-8"))
        c_md = zf.read("deliverable.md").decode("utf-8")
        assert c_cert["deliverable_stale"] is False
        assert c_cert["has_current_ai_deliverable"] is False
        assert c_cert["record_integrity_valid"] is True
        assert "DRC-01C Reply under Policy v1.1" not in c_md


def test_dpdp_shield_edge_cases_and_false_positive_guards():
    shield = DPDPShield(region="asia-south1")
    sample = (
        "Lower PAN: abcde1234f | Lower Prop GSTIN: 27abcpk8841m1z2 | Lower IFSC: hdfc0001204 | "
        "Aadhaar1: 2345 6789 0123 | Aadhaar2: 3456-7890-1234 | Aadhaar3: 456789012345 | "
        "Tel1: +91-98450-11204. Tel2: 984-501-1204 | Tel3: +91 984 501 1204 | Intl: +1-415-555-0199 | "
        "IBAN: DE89370400440532013000 | UPI: shop123@okaxis1 | "
        "Invoice No: 9876543210 | PO# 8765432109 | E-Way Bill: 981492038471 | Taxable: 6500000000"
    )
    masked = shield.mask_text(sample)

    # All sensitive PII must be masked
    for secret in (
        "abcde1234f",
        "abcpk8841m",
        "hdfc0001204",
        "2345 6789 0123",
        "3456-7890-1234",
        "456789012345",
        "+91-98450-11204",
        "984-501-1204",
        "+91 984 501 1204",
        "+1-415-555-0199",
        "DE89370400440532013000",
        "shop123@okaxis1",
    ):
        assert secret not in masked, f"Leaked PII: {secret} in {masked}"

    # Non-PII business numbers must NOT be corrupted
    for keep in ("Invoice No: 9876543210", "PO# 8765432109", "E-Way Bill: 981492038471", "Taxable: 6500000000"):
        assert keep in masked, f"False positive corrupted: {keep} in {masked}"

    # Sentence-ending period preserved outside placeholder
    assert "<PHONE_2>." in masked or "<PHONE_1>." in masked
    assert shield.rehydrate(masked) == sample

    # Structured dict non-PII numeric IDs preserved
    data_masked = shield.mask_data({"invoice_no": "9876543210", "supplier_pan": "abcde1234f"})
    assert data_masked["invoice_no"] == "9876543210"
    assert data_masked["supplier_pan"].startswith("<PAN_")


def test_audit_pack_detects_tampered_invoice_and_reconciliation_records():
    client = _make_isolated_client()
    aud = client.post("/api/invoices/audit-demo/01_einvoice_valid_qr.png").json()["audit"]
    recon = client.post("/api/reconcile/demo").json()["reconciliation"]

    # Clean exports verify integrity
    clean_inv = client.get(f"/api/invoices/{aud['audit_id']}/audit-pack")
    with zipfile.ZipFile(io.BytesIO(clean_inv.content), "r") as zf:
        cert = json.loads(zf.read("verification_certificate.json").decode("utf-8"))
        assert cert["record_integrity_valid"] is True
        assert cert["record_hash_valid"] is True
        assert cert["policy_hash_valid"] is True
        assert "VERIFIED ✓" in zf.read("audit_report.html").decode("utf-8")

    # Tamper invoice audit ITC in SQLite
    with db_mod._connect() as conn:
        row = conn.execute("SELECT payload_json FROM invoice_audits WHERE audit_id = ?", (aud["audit_id"],)).fetchone()
        payload = json.loads(row["payload_json"])
        payload["verification"]["itc_eligible"] = 9999999.0
        conn.execute(
            "UPDATE invoice_audits SET payload_json = ? WHERE audit_id = ?",
            (json.dumps(payload), aud["audit_id"]),
        )

    tamp_inv = client.get(f"/api/invoices/{aud['audit_id']}/audit-pack")
    assert tamp_inv.status_code == 200
    with zipfile.ZipFile(io.BytesIO(tamp_inv.content), "r") as zf:
        cert = json.loads(zf.read("verification_certificate.json").decode("utf-8"))
        html_doc = zf.read("audit_report.html").decode("utf-8")
        md_doc = zf.read("deliverable.md").decode("utf-8")
        assert cert["record_integrity_valid"] is False
        assert cert["record_hash_valid"] is False
        assert "TAMPER ALERT" in html_doc
        assert "TAMPER ALERT" in md_doc
        assert "VERIFIED ✓" not in html_doc

    # Tamper reconciliation variance in SQLite
    with db_mod._connect() as conn:
        row = conn.execute(
            "SELECT payload_json FROM reconciliation_runs WHERE run_id = ?", (recon["run_id"],)
        ).fetchone()
        r_payload = json.loads(row["payload_json"])
        r_payload["drc01c_variance_amount"] = 0.0
        conn.execute(
            "UPDATE reconciliation_runs SET payload_json = ? WHERE run_id = ?",
            (json.dumps(r_payload), recon["run_id"]),
        )

    tamp_rec = client.get(f"/api/reconciliation/{recon['run_id']}/audit-pack")
    assert tamp_rec.status_code == 200
    with zipfile.ZipFile(io.BytesIO(tamp_rec.content), "r") as zf:
        cert = json.loads(zf.read("verification_certificate.json").decode("utf-8"))
        html_doc = zf.read("audit_report.html").decode("utf-8")
        md_doc = zf.read("deliverable.md").decode("utf-8")
        assert cert["record_integrity_valid"] is False
        assert cert["record_hash_valid"] is False
        assert "TAMPER ALERT" in html_doc
        assert "TAMPER ALERT" in md_doc
        assert "VERIFIED ✓" not in html_doc


def test_simulated_roles_label_rendered_on_index():
    client = _make_isolated_client()
    r = client.get("/")
    assert r.status_code == 200
    assert "Simulated roles (demo). Production: SSO/IAP identity, not a client header." in r.text
    assert "Simulated roles (demo)" in r.text
