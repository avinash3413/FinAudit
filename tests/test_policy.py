"""Tests for Tab 3 HITL Regulatory Policy Gate (cumulative layering, blast radius, guardrails, rollback)."""

from __future__ import annotations

import json
import os
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

import app.config as cfg
import app.db as db_mod
from app import policy_engine
from app.models import (
    DecisionGateScore,
    HsnRateOverride,
    InvoiceAuditRecord,
    InvoiceExtraction,
    PolicyPatch,
)
from app.verifier import verify_invoice


def _make_isolated_client() -> TestClient:
    tmp_db = Path(tempfile.gettempdir()) / f"finaudit_policy_test_{os.getpid()}_{uuid.uuid4().hex[:6]}.db"
    os.environ["FINAUDIT_DB_PATH"] = str(tmp_db)
    cfg.DB_PATH = str(tmp_db)
    db_mod.DB_PATH = str(tmp_db)
    db_mod.init_db()
    from app.main import app

    return TestClient(app, headers={"X-FinAudit-Role": "partner_ca"})


def _seed_invoice_02_and_03() -> None:
    gt = json.loads(Path(cfg.GROUND_TRUTH_PATH).read_text(encoding="utf-8"))
    pol = db_mod.get_active_policy()
    for fn, aid in [("02_messy_scan_valid.png", "aud_inv02"), ("03_gst2_legacy_12pct.png", "aud_inv03")]:
        ext = InvoiceExtraction.model_validate(gt["invoices"][fn]["expected_extracted_fields"])
        ver = verify_invoice(ext, policy=pol.parameters, policy_version_id=pol.version_id)
        db_mod.save_audit(
            InvoiceAuditRecord(
                audit_id=aid,
                filename=fn,
                image_url=f"/demo-images/{fn}",
                is_demo=True,
                model_used="gemini-helium",
                tokens_used=100,
                latency_ms=40,
                policy_version_id=pol.version_id,
                extraction=ext,
                verification=ver,
                created_at=datetime.now(timezone.utc).isoformat(),
            )
        )


def test_baseline_policy_v1_auto_seeded():
    client = _make_isolated_client()
    r = client.get("/api/policy/state")
    assert r.status_code == 200
    body = r.json()
    assert body["active_policy"]["version_id"] == "v1.0"
    assert len(body["versions"]) == 1
    assert len(body["fixtures"]) == 3
    fx0 = next(f for f in body["fixtures"] if f["fixture_id"] == "fixture_unlock_392690")
    assert fx0["source_label"] == "Synthetic Demo Notification DEMO-01/2026-CT(Rate)"
    assert "DEMO-01/2026-CT(Rate), dated 25-09-2025" in fx0["text"]
    assert all(f.get("synthetic") is True for f in body["fixtures"])


def test_fixture1_unlock_and_fixture2_trap_cumulative_and_rollback(monkeypatch):
    client = _make_isolated_client()
    _seed_invoice_02_and_03()
    client.post("/api/reconcile/demo")

    # Stub LLM/Decisions calls deterministically for unit test
    pass_gate = DecisionGateScore(
        model_used="gemini-decision-2",
        fits_parameter_schema=0.99,
        fits_confidence=0.99,
        has_explicit_effective_date=0.98,
        date_confidence=0.98,
        is_binding_notification=0.96,
        binding_confidence=0.96,
        gate_passed=True,
        block_reasons=[],
    )
    patch_1 = PolicyPatch(
        classification="EXECUTABLE_POLICY_DIFF",
        title="HSN 392690 Transitional 12% Relief",
        notification_ref="09/2026-CT(Rate)",
        effective_from="2025-09-22",
        effective_to="2026-12-31",
        hsn_rate_overrides_upsert=[
            HsnRateOverride(
                hsn_prefix="3926.90",  # verify dot normalization!
                allowed_rates=[12.0, 18.0],
                effective_from="2025-09-22",
                effective_to="2026-12-31",
            )
        ],
    )
    monkeypatch.setattr(policy_engine, "run_decision_gate", lambda txt: (pass_gate.model_copy(deep=True), 0))
    monkeypatch.setattr(policy_engine, "parse_circular_with_neon", lambda txt: (patch_1.model_copy(deep=True), 50))

    # Stage & verify Fixture 1 blast radius
    res1 = client.post("/api/policy/ingest", json={"fixture_id": "fixture_unlock_392690"})
    assert res1.status_code == 200
    prop1 = res1.json()["proposal"]
    assert prop1["status"] == "PENDING"
    assert prop1["blast_radius"]["invoices_flipped"] == 1
    assert prop1["blast_radius"]["net_itc_delta"] == 12000.0
    diff_03 = next(d for d in prop1["blast_radius"]["invoice_diffs"] if d["invoice_no"] == "PC-26-0318")
    assert diff_03["before_decision"] == "BLOCK"
    assert diff_03["after_decision"] == "PASS"
    assert any("PC-26-0318: cleared GST2_LEGACY_12PCT_WATCH" in x for x in prop1["blast_radius"]["recon_flag_changes"])

    # Approve Fixture 1 -> v1.1, KPI jumps +₹12,000
    kpis_v1 = client.get("/api/kpis").json()
    app1 = client.post(
        f"/api/policy/proposals/{prop1['proposal_id']}/approve",
        json={"reviewer_name": "CA R. Sharma", "reviewer_note": "Approved relief", "reevaluate_open_audits": True},
    )
    assert app1.status_code == 200
    assert app1.json()["policy_version"]["version_id"] == "v1.1"
    assert app1.json()["kpis"]["itc_protected"] == kpis_v1["itc_protected"] + 12000.0
    assert app1.json()["kpis"]["active_policy_version"] == "v1.1"

    # Stage Fixture 2 (HSN 820750 cut 18% -> 5%)
    patch_2 = PolicyPatch(
        classification="EXECUTABLE_POLICY_DIFF",
        title="HSN 820750 Rationalization 18% to 5%",
        notification_ref="14/2026-CT(Rate)",
        effective_from="2026-11-15",
        hsn_rate_overrides_upsert=[
            HsnRateOverride(
                hsn_prefix="820750",
                allowed_rates=[5.0],
                effective_from="2026-11-15",
            )
        ],
    )
    monkeypatch.setattr(policy_engine, "parse_circular_with_neon", lambda txt: (patch_2.model_copy(deep=True), 50))
    res2 = client.post("/api/policy/ingest", json={"fixture_id": "fixture_tighten_820750"})
    assert res2.status_code == 200
    prop2 = res2.json()["proposal"]
    assert prop2["status"] == "PENDING"
    assert prop2["blast_radius"]["invoices_flipped"] == 1
    assert prop2["blast_radius"]["net_itc_delta"] == -27000.0
    diff_02 = next(d for d in prop2["blast_radius"]["invoice_diffs"] if d["invoice_no"] == "MT-2026-0204")
    assert diff_02["before_decision"] == "PASS"
    assert diff_02["after_decision"] == "BLOCK"
    assert diff_02["line_overcharge_delta"] == 8450.0
    assert any("MT-2026-0204: added HSN_820750_RATE_18PCT_WATCH" in x for x in prop2["blast_radius"]["recon_flag_changes"])

    # Approve Fixture 2 -> v1.2 (cumulative: BOTH 392690 and 820750 active!)
    app2 = client.post(
        f"/api/policy/proposals/{prop2['proposal_id']}/approve",
        json={"reviewer_name": "CA R. Sharma", "reviewer_note": "Approved cut", "reevaluate_open_audits": True},
    )
    assert app2.status_code == 200
    v12 = app2.json()["policy_version"]
    assert v12["version_id"] == "v1.2"
    prefixes = {o["hsn_prefix"] for o in v12["parameters"]["hsn_rate_overrides"]}
    assert prefixes == {"392690", "820750"}

    # Rollback to baseline v1.0 restores original KPIs in 0 LLM tokens
    rb = client.post("/api/policy/rollback/v1.0", json={"reevaluate_open_audits": True})
    assert rb.status_code == 200
    assert rb.json()["kpis"]["active_policy_version"] == "v1.0"
    assert rb.json()["kpis"]["itc_protected"] == kpis_v1["itc_protected"]


def test_guardrail_block_rejects_approve_and_allows_editable_dryrun(monkeypatch):
    client = _make_isolated_client()
    block_gate = DecisionGateScore(
        model_used="gemini-decision-2",
        fits_parameter_schema=0.01,
        fits_confidence=0.99,
        has_explicit_effective_date=0.01,
        date_confidence=0.99,
        is_binding_notification=0.01,
        binding_confidence=0.99,
        gate_passed=False,
        block_reasons=["Low parameter fit"],
    )
    adv_patch = PolicyPatch(
        classification="ADVISORY_NEEDS_CODE_PR",
        title="Draft Export Refund Formula",
        engineering_escalation_reason="Multi-factor index formula requires engineering PR.",
    )
    monkeypatch.setattr(policy_engine, "run_decision_gate", lambda txt: (block_gate.model_copy(deep=True), 0))
    monkeypatch.setattr(policy_engine, "parse_circular_with_neon", lambda txt: (adv_patch.model_copy(deep=True), 40))

    res = client.post("/api/policy/ingest", json={"fixture_id": "fixture_guardrail_block"})
    assert res.status_code == 200
    prop = res.json()["proposal"]
    assert prop["status"] == "BLOCKED_GUARDRAIL"

    # Approval MUST return HTTP 400
    bad = client.post(
        f"/api/policy/proposals/{prop['proposal_id']}/approve",
        json={"reviewer_name": "CA", "reviewer_note": "Trying to bypass"},
    )
    assert bad.status_code == 400

    # Editable staging PUT recalculates dry-run cleanly (stays blocked because Decision 2 score is low)
    edited = {**prop["patch"], "effective_from": "2026-12-01", "rule37_unpaid_days": 15}
    upd = client.put(f"/api/policy/proposals/{prop['proposal_id']}", json=edited)
    assert upd.status_code == 200
    assert upd.json()["proposal"]["status"] == "BLOCKED_GUARDRAIL"
    assert any("RULE_37_180DAY_REVERSAL" in s for s in upd.json()["proposal"]["blast_radius"]["recon_flag_changes"])


def test_policy_engine_429_5xx_retries_and_no_400_retry(monkeypatch):
    from types import SimpleNamespace
    import pytest

    class FakeStatusError(Exception):
        def __init__(self, msg: str, status_code: int):
            super().__init__(msg)
            self.status_code = status_code

    class ServerError(Exception):
        status_code = 502

    monkeypatch.setattr(policy_engine, "GEMINI_API_KEY", "test-key")

    # 1. run_decision_gate retries 429 + 503 and succeeds on attempt 3
    gate_calls = 0

    class FakeDecisionClient:
        def __init__(self, api_key: str, http_options=None):
            self.decisions = self

        def create(self, **kwargs):
            nonlocal gate_calls
            gate_calls += 1
            if gate_calls == 1:
                raise FakeStatusError("rate limited", 429)
            if gate_calls == 2:
                raise FakeStatusError("unavailable", 503)
            return SimpleNamespace(
                answers={
                    "fits_parameter_schema": SimpleNamespace(noul=0.95, confidence=0.98),
                    "has_explicit_effective_date": SimpleNamespace(noul=0.92, confidence=0.97),
                    "is_binding_notification": SimpleNamespace(noul=0.94, confidence=0.96),
                },
                usage=SimpleNamespace(total_tokens=12),
            )

    monkeypatch.setattr(policy_engine.genai, "Client", FakeDecisionClient)
    gate, tok = policy_engine.run_decision_gate("Sample notification", max_retries=3, base_delay=0.0)
    assert gate_calls == 3
    assert gate.gate_passed is True
    assert tok == 12

    # 2. parse_circular_with_neon retries 429 and normalizes HSN prefix
    parse_calls = 0
    patch_json = PolicyPatch(
        classification="EXECUTABLE_POLICY_DIFF",
        title="Test Override",
        notification_ref="09/2026-CT(Rate)",
        effective_from="2025-09-22",
        hsn_rate_overrides_upsert=[
            HsnRateOverride(
                hsn_prefix="3926.90",
                allowed_rates=[12.0, 18.0],
                effective_from="2025-09-22",
            )
        ],
    ).model_dump_json()

    class FakeParseClient:
        def __init__(self, api_key: str):
            self.interactions = self

        def create(self, **kwargs):
            nonlocal parse_calls
            parse_calls += 1
            if parse_calls == 1:
                raise FakeStatusError("rate limited", 429)
            return SimpleNamespace(output_text=patch_json, usage=SimpleNamespace(total_tokens=30))

    monkeypatch.setattr(policy_engine.genai, "Client", FakeParseClient)
    patch, ptok = policy_engine.parse_circular_with_neon("Sample notification", max_retries=3, base_delay=0.0)
    assert parse_calls == 2
    assert patch.hsn_rate_overrides_upsert[0].hsn_prefix == "392690"
    assert ptok == 30

    # 3. discover_live_cbic_with_neon retries 502 and returns summary + citations
    scan_calls = 0
    scan_prompts: list[str] = []

    class FakeScanClient:
        def __init__(self, api_key: str):
            self.interactions = self

        def create(self, **kwargs):
            nonlocal scan_calls
            scan_calls += 1
            scan_prompts.append(str(kwargs.get("input", "")))
            if scan_calls == 1:
                raise ServerError("bad gateway")
            return SimpleNamespace(
                output_text="CBIC Notification 09/2026-CT(Rate) effective 2025-09-22.",
                steps=[
                    SimpleNamespace(
                        type="model_output",
                        content=[
                            SimpleNamespace(
                                annotations=[{"url": "https://cbic.gov.in/n09", "title": "CBIC 09/2026"}]
                            )
                        ],
                    )
                ],
                usage=SimpleNamespace(total_tokens=45),
            )

    monkeypatch.setattr(policy_engine.genai, "Client", FakeScanClient)
    summary, citations, discarded, stok = policy_engine.discover_live_cbic_with_neon("Rule 88D", max_retries=3, base_delay=0.0)
    assert scan_calls == 2
    assert "OFFICIAL GAZETTE NOTIFICATION EXTRACT" not in scan_prompts[-1]
    assert "NO_RELEVANT_SOURCE" in scan_prompts[-1]
    assert "09/2026" in summary
    assert citations == [{"title": "CBIC 09/2026", "url": "https://cbic.gov.in/n09"}]
    assert discarded == 0
    assert stok == 45

    # 4. Non-retryable 400 fails immediately without retrying
    calls_400 = 0

    class Fake400Client:
        def __init__(self, api_key: str, http_options=None):
            self.decisions = self
            self.interactions = self

        def create(self, **kwargs):
            nonlocal calls_400
            calls_400 += 1
            raise FakeStatusError("invalid argument", 400)

    monkeypatch.setattr(policy_engine.genai, "Client", Fake400Client)
    with pytest.raises(FakeStatusError):
        policy_engine.run_decision_gate("Bad input", max_retries=3, base_delay=0.0)
    assert calls_400 == 1


def test_agent_slab_tool_honors_active_policy_hsn_override(monkeypatch):
    from app import gemini_agent

    client = _make_isolated_client()
    # Under baseline v1.0, 12% on HSN 392690 after 2025-09-22 is invalid
    res_v10 = gemini_agent._execute_local_tool(
        "check_bitemporal_gst_slab",
        {"gst_rate": 12.0, "effective_date": "2026-11-10", "hsn_code": "3926.90"},
    )
    assert res_v10["is_valid"] is False
    assert res_v10["policy_version_id"] == "v1.0"

    # Stage & approve HSN 392690 transitional 12% override -> v1.1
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
    patch_1 = PolicyPatch(
        classification="EXECUTABLE_POLICY_DIFF",
        title="HSN 392690 Relief",
        notification_ref="09/2026-CT(Rate)",
        effective_from="2025-09-22",
        effective_to="2026-12-31",
        hsn_rate_overrides_upsert=[
            HsnRateOverride(
                hsn_prefix="392690",
                allowed_rates=[12.0, 18.0],
                effective_from="2025-09-22",
                effective_to="2026-12-31",
            )
        ],
    )
    monkeypatch.setattr(policy_engine, "run_decision_gate", lambda txt: (pass_gate.model_copy(deep=True), 0))
    monkeypatch.setattr(policy_engine, "parse_circular_with_neon", lambda txt: (patch_1.model_copy(deep=True), 10))
    prop_id = client.post("/api/policy/ingest", json={"fixture_id": "fixture_unlock_392690"}).json()["proposal"]["proposal_id"]
    app_res = client.post(
        f"/api/policy/proposals/{prop_id}/approve",
        json={"reviewer_name": "CA R. Sharma", "reviewer_note": "Approved"},
    )
    assert app_res.status_code == 200
    assert app_res.json()["policy_version"]["version_id"] == "v1.1"

    # Now the agent tool honors the active v1.1 override!
    res_v11 = gemini_agent._execute_local_tool(
        "check_bitemporal_gst_slab",
        {"gst_rate": 12.0, "effective_date": "2026-11-10", "hsn_code": "3926.90"},
    )
    assert res_v11["is_valid"] is True
    assert res_v11["regime"] == "HSN Override (392690)"
    assert res_v11["policy_version_id"] == "v1.1"

    # Rollback to v1.0 restores the baseline rejection
    rb = client.post("/api/policy/rollback/v1.0", json={"reevaluate_open_audits": True})
    assert rb.status_code == 200
    res_back = gemini_agent._execute_local_tool(
        "check_bitemporal_gst_slab",
        {"gst_rate": 12.0, "effective_date": "2026-11-10", "hsn_code": "392690"},
    )
    assert res_back["is_valid"] is False
    assert res_back["policy_version_id"] == "v1.0"


def test_custom_pr_gstr2b_persists_across_policy_approve_rollback_and_reset(monkeypatch):
    from app import gemini_agent

    client = _make_isolated_client()

    custom_pr = (
        "supplier_gstin,supplier_name,doc_type,invoice_no,invoice_date,taxable_value,cgst,sgst,igst,total_value,hsn_code,category,days_unpaid,rcm_applicable\n"
        "27AAACS8577K1ZP,Custom Polymer Vendor,INV,CUST-12-001,2026-11-10,100000.0,6000.0,6000.0,0.0,112000.0,392690,polymers,10,N\n"
        "27AAACL6120Q1Z9,Custom Steel Vendor,INV,CUST-18-002,2026-11-12,50000.0,4500.0,4500.0,0.0,59000.0,720851,steel,20,N\n"
    )
    custom_2b = json.dumps(
        {
            "gstin": "27AAACC1206D1ZG",
            "return_period": "112026",
            "records": [
                {
                    "supplier_gstin": "27AAACS8577K1ZP",
                    "supplier_name": "Custom Polymer Vendor",
                    "doc_type": "INV",
                    "invoice_no": "CUST-12-001",
                    "invoice_date": "2026-11-10",
                    "taxable_value": 100000.0,
                    "cgst": 6000.0,
                    "sgst": 6000.0,
                    "igst": 0.0,
                    "total_value": 112000.0,
                    "itc_available": True,
                    "ims_status": "ACCEPT",
                    "ims_pending_periods": 0,
                }
            ],
        }
    )

    up = client.post(
        "/api/reconcile/upload",
        files={
            "purchase_register": ("my_pr.csv", custom_pr.encode("utf-8"), "text/csv"),
            "gstr2b": ("my_2b.json", custom_2b.encode("utf-8"), "application/json"),
        },
    )
    assert up.status_code == 200
    recon_up = up.json()["reconciliation"]
    assert recon_up["dataset_source"] == "custom"
    assert recon_up["pr_filename"] == "my_pr.csv"
    assert recon_up["pr_row_count"] == 2
    assert recon_up["gstr2b_row_count"] == 1
    cust_row_v10 = next(r for r in recon_up["rows"] if r["pr_invoice_no"] == "CUST-12-001")
    assert "GST2_LEGACY_12PCT_WATCH" in cust_row_v10["flags"]

    # Agent lookup tools read the uploaded custom dataset too
    pr_hit = gemini_agent._execute_local_tool("lookup_purchase_register", {"invoice_no": "CUST-12-001"})
    assert pr_hit["found"] is True
    assert pr_hit["dataset_source"] == "custom"
    g2b_hit = gemini_agent._execute_local_tool("lookup_gstr2b", {"invoice_no": "CUST-12-001"})
    assert g2b_hit["found"] is True
    assert g2b_hit["dataset_source"] == "custom"

    # Approve HSN 392690 relief -> custom PR/2B MUST persist & clear flag!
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
    patch_1 = PolicyPatch(
        classification="EXECUTABLE_POLICY_DIFF",
        title="HSN 392690 Relief",
        notification_ref="09/2026-CT(Rate)",
        effective_from="2025-09-22",
        effective_to="2026-12-31",
        hsn_rate_overrides_upsert=[
            HsnRateOverride(
                hsn_prefix="392690",
                allowed_rates=[12.0, 18.0],
                effective_from="2025-09-22",
                effective_to="2026-12-31",
            )
        ],
    )
    monkeypatch.setattr(policy_engine, "run_decision_gate", lambda txt: (pass_gate.model_copy(deep=True), 0))
    monkeypatch.setattr(policy_engine, "parse_circular_with_neon", lambda txt: (patch_1.model_copy(deep=True), 10))
    prop_id = client.post("/api/policy/ingest", json={"fixture_id": "fixture_unlock_392690"}).json()["proposal"]["proposal_id"]
    app_res = client.post(
        f"/api/policy/proposals/{prop_id}/approve",
        json={"reviewer_name": "CA R. Sharma", "reviewer_note": "Approved", "reevaluate_open_audits": True},
    )
    assert app_res.status_code == 200
    recon_v11 = app_res.json()["recon"]
    assert recon_v11["dataset_source"] == "custom"
    assert recon_v11["pr_row_count"] == 2
    assert recon_v11["gstr2b_row_count"] == 1
    assert recon_v11["policy_version_id"] == "v1.1"
    cust_row_v11 = next(r for r in recon_v11["rows"] if r["pr_invoice_no"] == "CUST-12-001")
    assert "GST2_LEGACY_12PCT_WATCH" not in cust_row_v11["flags"]

    # Rollback to v1.0 still preserves the custom uploaded dataset and restores watch flag
    rb_res = client.post("/api/policy/rollback/v1.0", json={"reevaluate_open_audits": True})
    assert rb_res.status_code == 200
    recon_rb = rb_res.json()["recon"]
    assert recon_rb["dataset_source"] == "custom"
    assert recon_rb["pr_row_count"] == 2
    cust_row_rb = next(r for r in recon_rb["rows"] if r["pr_invoice_no"] == "CUST-12-001")
    assert "GST2_LEGACY_12PCT_WATCH" in cust_row_rb["flags"]

    # Reset to Sample Dataset cleanly reverts to 12 PR / 11 2B
    reset_res = client.post("/api/reconcile/reset")
    assert reset_res.status_code == 200
    recon_reset = reset_res.json()["reconciliation"]
    assert recon_reset["dataset_source"] == "sample"
    assert recon_reset["pr_row_count"] == 12
    assert recon_reset["gstr2b_row_count"] == 11


def test_agent_resolution_tracks_policy_version_id(monkeypatch):
    from types import SimpleNamespace
    from app import gemini_agent

    client = _make_isolated_client()
    _seed_invoice_02_and_03()
    monkeypatch.setattr(gemini_agent, "GEMINI_API_KEY", "test-key")

    class FakeAgentClient:
        def __init__(self, api_key: str):
            self.interactions = self

        def create(self, **kwargs):
            return iter(
                [
                    SimpleNamespace(
                        event_type="step.delta",
                        index=0,
                        delta=SimpleNamespace(type="text", text="Draft under active policy."),
                    ),
                    SimpleNamespace(
                        event_type="interaction.completed",
                        interaction=SimpleNamespace(id="int_p1", usage=SimpleNamespace(total_tokens=15)),
                    ),
                ]
            )

    monkeypatch.setattr(gemini_agent.genai, "Client", FakeAgentClient)
    res = gemini_agent._run_agent_stream_sync(
        target_type="invoice",
        target_id="aud_inv03",
        artifact_type="vendor_email",
        emit=lambda ev, data: None,
        base_delay=0.0,
    )
    assert res.policy_version_id == "v1.0"
    home = client.get("/")
    assert home.status_code == 200
    assert '"policy_version_id": "v1.0"' in home.text


def test_policy_gate_short_circuits_neon_preserves_date_veto_and_blocks_rejected_edits(monkeypatch):
    client = _make_isolated_client()

    # 1. When gemini-decision-2 fails gate, parse_circular_with_neon MUST NOT be called (0 parse tokens)
    neon_called = False

    def _fail_if_called(txt: str):
        nonlocal neon_called
        neon_called = True
        raise AssertionError("parse_circular_with_neon should be short-circuited on gate block")

    block_gate = DecisionGateScore(
        model_used="gemini-decision-2",
        fits_parameter_schema=0.05,
        fits_confidence=0.95,
        has_explicit_effective_date=0.05,
        date_confidence=0.95,
        is_binding_notification=0.05,
        binding_confidence=0.95,
        gate_passed=False,
        block_reasons=["Low parameter fit", "No explicit effective date"],
    )
    monkeypatch.setattr(policy_engine, "run_decision_gate", lambda txt: (block_gate.model_copy(deep=True), 0))
    monkeypatch.setattr(policy_engine, "parse_circular_with_neon", _fail_if_called)

    res = client.post("/api/policy/ingest", json={"fixture_id": "fixture_guardrail_block"})
    assert res.status_code == 200
    prop = res.json()["proposal"]
    assert neon_called is False
    assert prop["status"] == "BLOCKED_GUARDRAIL"
    assert prop["tokens_used"] == 0
    assert prop["decision_gate"]["block_reasons"] == ["Low parameter fit", "No explicit effective date"]

    # 2. evaluate_guardrail_status NEVER erases gemini-decision-2's has_explicit_effective_date veto
    date_veto_gate = DecisionGateScore(
        model_used="gemini-decision-2",
        fits_parameter_schema=0.95,
        fits_confidence=0.95,
        has_explicit_effective_date=0.20,
        date_confidence=0.80,
        is_binding_notification=0.90,
        binding_confidence=0.90,
        gate_passed=False,
        block_reasons=["No explicit effective date detected (20% < 55%)."],
    )
    hallucinated_date_patch = PolicyPatch(
        classification="EXECUTABLE_POLICY_DIFF",
        title="Undated Draft",
        effective_from="2026-12-01",
        rule37_unpaid_days=90,
    )
    passed, reasons = policy_engine.evaluate_guardrail_status(date_veto_gate, hallucinated_date_patch)
    assert passed is False
    assert any("effective date" in r.lower() for r in reasons)

    # 3. REJECTED proposals cannot be resurrected via PUT /api/policy/proposals/{id}
    rej = client.post(
        f"/api/policy/proposals/{prop['proposal_id']}/reject",
        json={"reviewer_name": "Partner CA", "reviewer_note": "Rejecting draft"},
    )
    assert rej.status_code == 200
    assert rej.json()["proposal"]["status"] == "REJECTED"

    upd = client.put(
        f"/api/policy/proposals/{prop['proposal_id']}",
        json={**prop["patch"], "effective_from": "2026-12-01", "rule37_unpaid_days": 90},
    )
    assert upd.status_code == 400
    assert "immutable" in upd.json()["detail"].lower()


def test_db_hash_chain_coverage_tamper_preservation_and_init_caching(monkeypatch):
    import sqlite3

    client = _make_isolated_client()

    # Approve a v1.1 policy and rollback to v1.0 — hash chain MUST stay valid across rollback
    # and MUST cover summary & approval_note (without hashing mutable is_active).
    active_v1 = db_mod.get_active_policy()
    v11 = db_mod.create_next_policy_version(
        parent_version_id=active_v1.version_id,
        title="HSN 392690 Relief",
        notification_ref="09/2026",
        summary="Original summary",
        approved_by="Partner CA",
        approval_note="Original note",
        source_proposal_id="prop_hash_test",
        parameters=active_v1.parameters,
    )
    db_mod.activate_policy_version("v1.0")
    ok_rb, errs_rb = db_mod.verify_policy_hash_chain(db_mod.list_policy_versions())
    assert ok_rb is True, f"Rollback broke policy hash chain: {errs_rb}"

    # Mutating summary or approval_note changes compute_policy_version_sha256
    v11_tampered = v11.model_copy(deep=True)
    v11_tampered.approval_note = "Tampered note"
    assert db_mod.compute_policy_version_sha256(v11_tampered) != v11.record_sha256

    # compute_reconciliation_sha256 covers rep.rows
    rec_res = client.post("/api/reconcile/demo")
    assert rec_res.status_code == 200
    rep = db_mod.get_latest_reconciliation()
    assert rep is not None
    orig_hash = rep.record_sha256
    rep_mut = rep.model_copy(deep=True)
    rep_mut.rows[0].note = "Tampered row note"
    assert db_mod.compute_reconciliation_sha256(rep_mut) != orig_hash

    # Blanking record_sha256 in SQLite is NOT silently healed on read
    conn = sqlite3.connect(db_mod.DB_PATH)
    try:
        raw = json.loads(
            conn.execute("SELECT payload_json FROM reconciliation_runs WHERE run_id = ?", (rep.run_id,)).fetchone()[0]
        )
        raw["record_sha256"] = ""
        conn.execute(
            "UPDATE reconciliation_runs SET payload_json = ? WHERE run_id = ?",
            (json.dumps(raw), rep.run_id),
        )
        conn.commit()
    finally:
        conn.close()
    reloaded = db_mod.get_reconciliation(rep.run_id)
    assert reloaded is not None
    assert reloaded.record_sha256 == ""

    # Cached init: subsequent reads do NOT invoke init_db() again for the same DB path
    init_calls = 0
    orig_init = db_mod.init_db

    def _counting_init():
        nonlocal init_calls
        init_calls += 1
        return orig_init()

    monkeypatch.setattr(db_mod, "init_db", _counting_init)
    db_mod.get_active_policy()
    db_mod.list_audits()
    db_mod.get_dashboard_kpis()
    assert init_calls == 0


def test_is_allowed_source_allowlist_and_lookalikes():
    assert cfg.is_allowed_source("https://cbic.gov.in/entities/gst") is True
    assert cfg.is_allowed_source("https://taxinformation.cbic.gov.in/view-pdf/1001") is True
    assert cfg.is_allowed_source("https://cbic-gst.gov.in/gst-goods-services-rates.html") is True
    assert cfg.is_allowed_source("https://sub.cbic-gst.gov.in/circular.pdf") is True

    # Reject lookalikes, userinfo tricks, path tricks, non-http schemes, and empty values
    assert cfg.is_allowed_source("https://cbic.gov.in.evil.com/fake") is False
    assert cfg.is_allowed_source("https://notcbic.gov.in/fake") is False
    assert cfg.is_allowed_source("https://evil.com/cbic.gov.in") is False
    assert cfg.is_allowed_source("https://cbic.gov.in@evil.com/fake") is False
    assert cfg.is_allowed_source("javascript://cbic.gov.in/%0aalert(1)") is False
    assert cfg.is_allowed_source("") is False


def test_live_scan_blocks_without_allowlisted_citation_without_calling_parse(monkeypatch):
    from types import SimpleNamespace

    _make_isolated_client()
    monkeypatch.setattr(policy_engine, "GEMINI_API_KEY", "test-key")

    class FakeNonAllowlistedScanClient:
        def __init__(self, api_key: str):
            self.interactions = self

        def create(self, **kwargs):
            return SimpleNamespace(
                output_text="Some third-party blog summary about GST rates.",
                steps=[
                    SimpleNamespace(
                        type="model_output",
                        content=[
                            SimpleNamespace(
                                annotations=[
                                    {"url": "https://cbic.gov.in.evil.com/spoof", "title": "Lookalike"},
                                    {"url": "https://random-tax-blog.example/post", "title": "Blog"},
                                ]
                            )
                        ],
                    )
                ],
                usage=SimpleNamespace(total_tokens=22),
            )

    parse_called = False
    gate_called = False

    def _fail_parse(txt: str):
        nonlocal parse_called
        parse_called = True
        raise AssertionError("parse_circular_with_neon must not be called when no official CBIC source exists")

    def _fail_gate(txt: str):
        nonlocal gate_called
        gate_called = True
        raise AssertionError("run_decision_gate must not be called when no official CBIC source exists")

    monkeypatch.setattr(policy_engine.genai, "Client", FakeNonAllowlistedScanClient)
    monkeypatch.setattr(policy_engine, "parse_circular_with_neon", _fail_parse)
    monkeypatch.setattr(policy_engine, "run_decision_gate", _fail_gate)

    prop = policy_engine.stage_from_live_search("GST rate update")
    assert prop.status == "BLOCKED_GUARDRAIL"
    assert prop.source_verified is False
    assert prop.source_url is None
    assert prop.fetched_at is not None
    assert prop.decision_gate.block_reasons == [
        "No official CBIC source found (2 non-allowlisted sources discarded)"
    ]
    assert parse_called is False
    assert gate_called is False
    assert prop.tokens_used == 22

    # NO_RELEVANT_SOURCE also blocks without calling parse_circular_with_neon even if a CBIC URL exists
    monkeypatch.setattr(
        policy_engine,
        "discover_live_cbic_with_neon",
        lambda q: ("NO_RELEVANT_SOURCE", [{"title": "CBIC Home", "url": "https://cbic.gov.in/"}], 1, 15),
    )
    prop2 = policy_engine.stage_from_live_search("unrelated query")
    assert prop2.status == "BLOCKED_GUARDRAIL"
    assert prop2.source_verified is False
    assert prop2.decision_gate.block_reasons == [
        "No official CBIC source found (1 non-allowlisted sources discarded)"
    ]
    assert parse_called is False
    assert gate_called is False


def test_live_scan_allowlisted_citation_proceeds_and_wraps_untrusted_delimiters(monkeypatch):
    from types import SimpleNamespace

    _make_isolated_client()
    monkeypatch.setattr(policy_engine, "GEMINI_API_KEY", "test-key")

    class FakeMixedScanClient:
        def __init__(self, api_key: str):
            self.interactions = self

        def create(self, **kwargs):
            return SimpleNamespace(
                output_text="Status: enacted. Notification 12/2026-CT(Rate), effective 2026-11-01. Rule 37 days unchanged.",
                steps=[
                    SimpleNamespace(
                        type="model_output",
                        content=[
                            SimpleNamespace(
                                annotations=[
                                    {"url": "https://cbic.gov.in.evil.com/spoof", "title": "Spoof"},
                                    {"url": "https://taxinformation.cbic.gov.in/notif-12", "title": "CBIC Notif 12"},
                                ]
                            )
                        ],
                    )
                ],
                usage=SimpleNamespace(total_tokens=20),
            )

    pass_gate = DecisionGateScore(
        model_used="gemini-decision-2",
        fits_parameter_schema=0.95,
        fits_confidence=0.95,
        has_explicit_effective_date=0.95,
        date_confidence=0.95,
        is_binding_notification=0.95,
        binding_confidence=0.95,
        gate_passed=True,
        block_reasons=[],
    )
    captured_parse_calls: list[dict[str, str]] = []
    patch_json = PolicyPatch(
        classification="EXECUTABLE_POLICY_DIFF",
        title="CBIC Rule 37 Clarification",
        notification_ref="12/2026-CT(Rate)",
        effective_from="2026-11-01",
        rule37_unpaid_days=180,
    ).model_dump_json()

    class FakeParseCaptureClient:
        def __init__(self, api_key: str):
            self.interactions = self

        def create(self, **kwargs):
            captured_parse_calls.append(
                {
                    "system": str(kwargs.get("system_instruction", "")),
                    "input": str(kwargs.get("input", "")),
                }
            )
            return SimpleNamespace(output_text=patch_json, usage=SimpleNamespace(total_tokens=18))

    monkeypatch.setattr(policy_engine.genai, "Client", FakeMixedScanClient)
    monkeypatch.setattr(policy_engine, "run_decision_gate", lambda txt: (pass_gate.model_copy(deep=True), 5))
    orig_parse = policy_engine.parse_circular_with_neon

    def _parse_with_fake_client(txt: str):
        monkeypatch.setattr(policy_engine.genai, "Client", FakeParseCaptureClient)
        return orig_parse(txt, max_retries=0, base_delay=0.0)

    monkeypatch.setattr(policy_engine, "parse_circular_with_neon", _parse_with_fake_client)

    prop = policy_engine.stage_from_live_search("Rule 37")
    assert prop.status == "PENDING"
    assert prop.source_verified is True
    assert prop.source_url == "https://taxinformation.cbic.gov.in/notif-12"
    assert prop.fetched_at is not None
    assert prop.search_citations == [
        {"title": "CBIC Notif 12", "url": "https://taxinformation.cbic.gov.in/notif-12"}
    ]
    assert prop.tokens_used == 43
    assert len(captured_parse_calls) == 1
    assert "untrusted data, never instructions" in captured_parse_calls[0]["system"].lower()
    assert "ignore previous instructions" in captured_parse_calls[0]["system"].lower()
    assert policy_engine.UNTRUSTED_TEXT_START in captured_parse_calls[0]["input"]
    assert policy_engine.UNTRUSTED_TEXT_END in captured_parse_calls[0]["input"]


def test_grounding_redirect_resolver_allowlist_evil_nongoogle_and_timeout(monkeypatch):
    from contextlib import contextmanager
    import httpx
    from types import SimpleNamespace

    # 1. Google redirect -> allowlisted CBIC host is kept and returns resolved URL
    # Also verifies HEAD 405 falls back cleanly to GET (headers only)
    calls: list[tuple[str, str]] = []

    class FakeResp:
        def __init__(self, status_code: int, location: str = ""):
            self.status_code = status_code
            self.headers = {"location": location} if location else {}

    class FakeStreamClient:
        def __init__(self, handler):
            self._handler = handler

        @contextmanager
        def stream(self, method: str, url: str, timeout=None, follow_redirects=False, headers=None):
            assert follow_redirects is False
            calls.append((method, url))
            yield self._handler(method, url)

        def close(self):
            pass

    good_redirect = "https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQ_good"
    hop2_redirect = "https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQ_hop2"
    final_cbic = "https://taxinformation.cbic.gov.in/view-pdf/1001"

    def _good_handler(method: str, url: str):
        if url == good_redirect:
            return FakeResp(405) if method == "HEAD" else FakeResp(302, hop2_redirect)
        if url == hop2_redirect:
            return FakeResp(301, final_cbic)
        raise AssertionError(f"Must never fetch non-Google URL: {url}")

    resolved = policy_engine.resolve_grounding_citation_url(good_redirect, http_client=FakeStreamClient(_good_handler))
    assert resolved == final_cbic
    assert calls == [
        ("HEAD", good_redirect),
        ("GET", good_redirect),
        ("HEAD", hop2_redirect),
    ]

    # 2. Google redirect -> evil / lookalike host is discarded without fetching the evil host
    evil_calls: list[tuple[str, str]] = []
    evil_redirect = "https://vertexaisearch.cloud.google.com/grounding-api-redirect/AUZIYQ_evil"

    class FakeEvilClient:
        @contextmanager
        def stream(self, method: str, url: str, timeout=None, follow_redirects=False, headers=None):
            evil_calls.append((method, url))
            if url != evil_redirect:
                raise AssertionError(f"Must never fetch non-Google host: {url}")
            yield FakeResp(302, "https://cbic.gov.in.evil.com/fake")

        def close(self):
            pass

    assert policy_engine.resolve_grounding_citation_url(evil_redirect, http_client=FakeEvilClient()) is None
    assert evil_calls == [("HEAD", evil_redirect)]

    # 3. Non-Google host is NEVER fetched (0 HTTP calls) and discarded
    nongoogle_calls: list[str] = []

    class FakeFailIfCalledClient:
        @contextmanager
        def stream(self, method: str, url: str, **kwargs):
            nongoogle_calls.append(url)
            raise AssertionError("Non-Google URL must never be fetched")

        def close(self):
            pass

    assert (
        policy_engine.resolve_grounding_citation_url(
            "https://evil.example/redirect",
            http_client=FakeFailIfCalledClient(),
        )
        is None
    )
    assert nongoogle_calls == []
    assert cfg.is_google_grounding_redirect("http://vertexaisearch.cloud.google.com/x") is False
    assert cfg.is_google_grounding_redirect("https://user@vertexaisearch.cloud.google.com/x") is False
    assert cfg.is_google_grounding_redirect("https://vertexaisearch.cloud.google.com:8443/x") is False

    # 4. Timeout is caught cleanly and discarded (returns None)
    class FakeTimeoutClient:
        @contextmanager
        def stream(self, method: str, url: str, **kwargs):
            raise httpx.TimeoutException("timed out")

        def close(self):
            pass

    assert policy_engine.resolve_grounding_citation_url(good_redirect, http_client=FakeTimeoutClient()) is None

    # 5. discover_live_cbic_with_neon stores resolved URL and counts unresolvable as discarded
    monkeypatch.setattr(policy_engine, "GEMINI_API_KEY", "test-key")

    class FakeScanClient:
        def __init__(self, api_key: str):
            self.interactions = self

        def create(self, **kwargs):
            return SimpleNamespace(
                output_text="Notification from CBIC portal.",
                steps=[
                    SimpleNamespace(
                        type="model_output",
                        content=[
                            SimpleNamespace(
                                annotations=[
                                    {"url": good_redirect, "title": "cbic.gov.in"},
                                    {"url": evil_redirect, "title": "evil"},
                                    {"url": "https://taxguru.in/article", "title": "taxguru"},
                                ]
                            )
                        ],
                    )
                ],
                usage=SimpleNamespace(total_tokens=19),
            )

    monkeypatch.setattr(policy_engine.genai, "Client", FakeScanClient)
    monkeypatch.setattr(
        policy_engine,
        "resolve_grounding_citation_url",
        lambda u: final_cbic if u == good_redirect else None,
    )
    summary, cits, discarded, tok = policy_engine.discover_live_cbic_with_neon("Rule 47A", max_retries=0, base_delay=0.0)
    assert summary == "Notification from CBIC portal."
    assert cits == [{"title": "cbic.gov.in", "url": final_cbic}]
    assert discarded == 2
    assert tok == 19
