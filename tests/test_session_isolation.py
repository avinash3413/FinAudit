"""Tests for opt-in per-session SQLite isolation, SSE ContextVar propagation, cleanup, and demo reset."""

from __future__ import annotations

import json
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

import app.config as cfg
import app.db as db_mod
from app import gemini_agent, policy_engine
from app.models import (
    DecisionGateScore,
    HsnRateOverride,
    InvoiceAuditRecord,
    InvoiceExtraction,
    PolicyPatch,
)
from app.verifier import verify_invoice

_SID_RE = re.compile(r"^[0-9a-f]{32}$")


def _pass_gate() -> DecisionGateScore:
    return DecisionGateScore(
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


def _setup_session_env(monkeypatch, tmp_path: Path):
    base_db = tmp_path / "base.db"
    sessions_dir = tmp_path / "sessions"
    monkeypatch.setenv("FINAUDIT_DB_PATH", str(base_db))
    monkeypatch.setenv("FINAUDIT_SESSION_ISOLATION", "1")
    monkeypatch.setattr(cfg, "DB_PATH", str(base_db))
    monkeypatch.setattr(db_mod, "DB_PATH", str(base_db))
    monkeypatch.setattr(cfg, "SESSION_DB_DIR", sessions_dir)
    monkeypatch.setattr(cfg, "SESSION_TTL_SECONDS", 6 * 3600)
    db_mod.init_db()
    from app.main import app

    return app, sessions_dir


def test_two_sessions_isolated_policy_approvals(monkeypatch, tmp_path: Path):
    app, sessions_dir = _setup_session_env(monkeypatch, tmp_path)
    monkeypatch.setattr(policy_engine, "run_decision_gate", lambda txt: (_pass_gate(), 0))

    client_a = TestClient(app, headers={"X-FinAudit-Role": "partner_ca"})
    client_b = TestClient(app, headers={"X-FinAudit-Role": "partner_ca"})

    ra = client_a.get("/api/policy/state")
    rb = client_b.get("/api/policy/state")
    assert ra.status_code == 200 and rb.status_code == 200
    assert "HttpOnly" in ra.headers.get("set-cookie", "")
    assert "SameSite=Lax" in ra.headers.get("set-cookie", "")
    sid_a = client_a.cookies.get("finaudit_sid")
    sid_b = client_b.cookies.get("finaudit_sid")
    assert sid_a and _SID_RE.fullmatch(sid_a)
    assert sid_b and _SID_RE.fullmatch(sid_b)
    assert sid_a != sid_b
    assert (sessions_dir / f"{sid_a}.db").exists()
    assert (sessions_dir / f"{sid_b}.db").exists()

    # Client A approves HSN 392690 -> v1.1
    patch_a = PolicyPatch(
        classification="EXECUTABLE_POLICY_DIFF",
        title="Client A HSN 392690",
        notification_ref="DEMO-A/2026",
        effective_from="2025-09-22",
        hsn_rate_overrides_upsert=[
            HsnRateOverride(hsn_prefix="392690", allowed_rates=[12.0, 18.0], effective_from="2025-09-22")
        ],
    )
    monkeypatch.setattr(policy_engine, "parse_circular_with_neon", lambda txt: (patch_a.model_copy(deep=True), 10))
    prop_a = client_a.post("/api/policy/ingest", json={"fixture_id": "fixture_unlock_392690"}).json()["proposal"]
    app_a = client_a.post(
        f"/api/policy/proposals/{prop_a['proposal_id']}/approve",
        json={"reviewer_name": "CA A", "reviewer_note": "Session A approve"},
    )
    assert app_a.status_code == 200
    assert app_a.json()["policy_version"]["version_id"] == "v1.1"

    # Client B must still see baseline v1.0 and zero proposals
    state_b = client_b.get("/api/policy/state").json()
    assert state_b["active_policy"]["version_id"] == "v1.0"
    assert len(state_b["proposals"]) == 0

    # Client B approves HSN 820750 -> its own v1.1
    patch_b = PolicyPatch(
        classification="EXECUTABLE_POLICY_DIFF",
        title="Client B HSN 820750",
        notification_ref="DEMO-B/2026",
        effective_from="2026-11-15",
        hsn_rate_overrides_upsert=[
            HsnRateOverride(hsn_prefix="820750", allowed_rates=[5.0], effective_from="2026-11-15")
        ],
    )
    monkeypatch.setattr(policy_engine, "parse_circular_with_neon", lambda txt: (patch_b.model_copy(deep=True), 10))
    prop_b = client_b.post("/api/policy/ingest", json={"fixture_id": "fixture_tighten_820750"}).json()["proposal"]
    app_b = client_b.post(
        f"/api/policy/proposals/{prop_b['proposal_id']}/approve",
        json={"reviewer_name": "CA B", "reviewer_note": "Session B approve"},
    )
    assert app_b.status_code == 200
    assert app_b.json()["policy_version"]["version_id"] == "v1.1"

    # Each client only sees its own HSN override
    prefixes_a = {
        o["hsn_prefix"]
        for o in client_a.get("/api/policy/state").json()["active_policy"]["parameters"]["hsn_rate_overrides"]
    }
    prefixes_b = {
        o["hsn_prefix"]
        for o in client_b.get("/api/policy/state").json()["active_policy"]["parameters"]["hsn_rate_overrides"]
    }
    assert prefixes_a == {"392690"}
    assert prefixes_b == {"820750"}


def test_invalid_cookie_path_traversal_rejected(monkeypatch, tmp_path: Path):
    app, sessions_dir = _setup_session_env(monkeypatch, tmp_path)
    client = TestClient(app)
    r = client.get("/api/policy/state", headers={"Cookie": "finaudit_sid=../../etc/passwd"})
    assert r.status_code == 200
    minted = client.cookies.get("finaudit_sid")
    assert minted and _SID_RE.fullmatch(minted)
    assert (sessions_dir / f"{minted}.db").exists()
    assert list(tmp_path.glob("*.db")) == [tmp_path / "base.db"]


def test_sse_stream_uses_session_db(monkeypatch, tmp_path: Path):
    app, sessions_dir = _setup_session_env(monkeypatch, tmp_path)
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
                        delta=SimpleNamespace(type="text", text="Session-isolated draft."),
                    ),
                    SimpleNamespace(
                        event_type="interaction.completed",
                        interaction=SimpleNamespace(id="int_sess_1", usage=SimpleNamespace(total_tokens=9)),
                    ),
                ]
            )

    monkeypatch.setattr(gemini_agent.genai, "Client", FakeAgentClient)

    client_a = TestClient(app)
    client_b = TestClient(app)
    assert client_a.get("/api/policy/state").status_code == 200
    assert client_b.get("/api/policy/state").status_code == 200
    sid_a = client_a.cookies.get("finaudit_sid")
    assert sid_a

    # Seed an invoice audit directly into Client A's session DB only
    gt = json.loads(Path(cfg.GROUND_TRUTH_PATH).read_text(encoding="utf-8"))
    ext = InvoiceExtraction.model_validate(gt["invoices"]["03_gst2_legacy_12pct.png"]["expected_extracted_fields"])
    tok = db_mod.set_session_db_path(str((sessions_dir / f"{sid_a}.db").resolve()))
    try:
        pol = db_mod.get_active_policy()
        ver = verify_invoice(ext, policy=pol.parameters, policy_version_id=pol.version_id)
        db_mod.save_audit(
            InvoiceAuditRecord(
                audit_id="aud_sess_a_only",
                filename="03_gst2_legacy_12pct.png",
                image_url="/demo-images/03_gst2_legacy_12pct.png",
                is_demo=True,
                model_used="gemini-helium",
                tokens_used=100,
                latency_ms=20,
                policy_version_id=pol.version_id,
                extraction=ext,
                verification=ver,
                created_at=datetime.now(timezone.utc).isoformat(),
            )
        )
    finally:
        db_mod.reset_session_db_path(tok)

    # Client B cannot access Client A's audit or stream it
    assert (
        client_b.get(
            "/api/agent/investigate/stream",
            params={"target_type": "invoice", "target_id": "aud_sess_a_only"},
        ).status_code
        == 404
    )

    # Client A streams successfully and persists resolution in Client A's DB only
    with client_a.stream(
        "GET",
        "/api/agent/investigate/stream",
        params={"target_type": "invoice", "target_id": "aud_sess_a_only", "artifact_type": "vendor_email"},
    ) as stream_resp:
        assert stream_resp.status_code == 200
        body = "".join(stream_resp.iter_text())
    assert "Session-isolated draft." in body
    assert "event: complete" in body

    res_a = client_a.get("/api/agent/resolutions/invoice/aud_sess_a_only").json()
    res_b = client_b.get("/api/agent/resolutions/invoice/aud_sess_a_only").json()
    assert len(res_a) == 1
    assert res_a[0]["markdown_output"] == "Session-isolated draft."
    assert res_b == []


def test_demo_reset_endpoint_gated_and_session_scoped(monkeypatch, tmp_path: Path):
    app, _sessions_dir = _setup_session_env(monkeypatch, tmp_path)
    monkeypatch.setattr(policy_engine, "run_decision_gate", lambda txt: (_pass_gate(), 0))
    patch_1 = PolicyPatch(
        classification="EXECUTABLE_POLICY_DIFF",
        title="HSN 392690 Relief",
        notification_ref="DEMO-01/2026-CT(Rate)",
        effective_from="2025-09-22",
        hsn_rate_overrides_upsert=[
            HsnRateOverride(hsn_prefix="392690", allowed_rates=[12.0, 18.0], effective_from="2025-09-22")
        ],
    )
    monkeypatch.setattr(policy_engine, "parse_circular_with_neon", lambda txt: (patch_1.model_copy(deep=True), 10))

    client_a = TestClient(app, headers={"X-FinAudit-Role": "partner_ca"})
    client_b = TestClient(app, headers={"X-FinAudit-Role": "partner_ca"})

    # Disabled when FINAUDIT_DEMO_MODE=0
    monkeypatch.setenv("FINAUDIT_DEMO_MODE", "0")
    assert client_a.post("/api/demo/reset").status_code == 404

    # Both clients approve v1.1 and run demo recon
    for c in (client_a, client_b):
        prop = c.post("/api/policy/ingest", json={"fixture_id": "fixture_unlock_392690"}).json()["proposal"]
        assert c.post(f"/api/policy/proposals/{prop['proposal_id']}/approve", json={"reviewer_name": "CA"}).status_code == 200
        assert c.post("/api/reconcile/demo").status_code == 200

    # Enable demo mode and reset Client A only
    monkeypatch.setenv("FINAUDIT_DEMO_MODE", "1")
    html = client_a.get("/").text
    assert "Reset demo" in html
    rst = client_a.post("/api/demo/reset")
    assert rst.status_code == 200
    assert rst.json()["active_policy"]["version_id"] == "v1.0"
    assert rst.json()["proposals"] == []
    assert rst.json()["versions"][0]["version_id"] == "v1.0"
    assert len(rst.json()["versions"]) == 1
    assert client_a.get("/api/reconcile/latest").json()["reconciliation"] is None

    # Client B must remain completely untouched
    state_b = client_b.get("/api/policy/state").json()
    assert state_b["active_policy"]["version_id"] == "v1.1"
    assert len(state_b["proposals"]) == 1
    assert client_b.get("/api/reconcile/latest").json()["reconciliation"] is not None


def test_stale_session_cleanup(tmp_path: Path):
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir(parents=True)
    old_sid = "a" * 32
    fresh_sid = "b" * 32
    other_file = sessions_dir / "keep_me.db"
    old_db = sessions_dir / f"{old_sid}.db"
    old_wal = sessions_dir / f"{old_sid}.db-wal"
    fresh_db = sessions_dir / f"{fresh_sid}.db"

    for f in (old_db, old_wal, fresh_db, other_file):
        f.write_bytes(b"test")

    old_ts = time.time() - (7 * 3600)
    os.utime(old_db, (old_ts, old_ts))
    os.utime(old_wal, (old_ts, old_ts))
    os.utime(other_file, (old_ts, old_ts))

    removed = db_mod.cleanup_stale_session_dbs(sessions_dir, max_age_seconds=6 * 3600)
    assert removed == 1
    assert not old_db.exists()
    assert not old_wal.exists()
    assert fresh_db.exists()
    assert other_file.exists()
