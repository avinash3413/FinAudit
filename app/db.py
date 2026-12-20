"""Lightweight SQLite persistence layer for FinAudit (WAL mode, Cloud Run /tmp friendly)."""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar, Token
import hashlib
import json
import re
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Optional

from app.config import DB_PATH
from app.models import (
    AgentResolution,
    InvoiceAuditRecord,
    PolicyParameters,
    PolicyProposal,
    PolicyVersion,
    ReconciliationReport,
)

GENESIS_HASH = "0" * 64
_INIT_LOCK = threading.Lock()
_INITIALIZED_DB_PATHS: set[str] = set()
_SESSION_DB_PATH: ContextVar[Optional[str]] = ContextVar("finaudit_session_db_path", default=None)
_SESSION_DB_STEM_RE = re.compile(r"^[0-9a-f]{32}$")


def get_session_db_path() -> Optional[str]:
    return _SESSION_DB_PATH.get()


def set_session_db_path(path: Optional[str]) -> Token[Optional[str]]:
    return _SESSION_DB_PATH.set(path)


def reset_session_db_path(token: Token[Optional[str]]) -> None:
    _SESSION_DB_PATH.reset(token)


def get_active_db_path() -> str:
    return _SESSION_DB_PATH.get() or DB_PATH


def _canonical_sha256(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def compute_policy_version_sha256(pv: PolicyVersion) -> str:
    payload = {
        "version_id": pv.version_id,
        "seq": pv.seq,
        "parent_version_id": pv.parent_version_id,
        "title": pv.title,
        "notification_ref": pv.notification_ref,
        "summary": pv.summary,
        "approved_by": pv.approved_by,
        "approver_name": pv.approver_name,
        "actor_role": pv.actor_role,
        "approval_note": pv.approval_note,
        "parameters": pv.parameters.model_dump(mode="json"),
        "prev_policy_sha256": pv.prev_policy_sha256,
    }
    return _canonical_sha256(payload)


def verify_policy_hash_chain(versions: list[PolicyVersion]) -> tuple[bool, list[str]]:
    """Verify SHA-256 hash-chain integrity across PolicyVersion rows ordered by seq ASC."""
    if not versions:
        return True, []
    ordered = sorted(versions, key=lambda v: v.seq)
    errors: list[str] = []
    for idx, pv in enumerate(ordered):
        expected_prev = GENESIS_HASH if idx == 0 else ordered[idx - 1].record_sha256
        if pv.prev_policy_sha256 != expected_prev:
            errors.append(
                f"{pv.version_id}: prev_policy_sha256 mismatch "
                f"(expected {expected_prev[:12]}…, got {pv.prev_policy_sha256[:12]}…)"
            )
        expected_hash = compute_policy_version_sha256(pv)
        if not pv.record_sha256 or pv.record_sha256 != expected_hash:
            errors.append(
                f"{pv.version_id}: record_sha256 mismatch "
                f"(expected {expected_hash[:12]}…, got {(pv.record_sha256 or 'empty')[:12]}…)"
            )
    return len(errors) == 0, errors


def compute_invoice_audit_sha256(rec: InvoiceAuditRecord) -> str:
    ex = rec.extraction
    v = rec.verification
    payload = {
        "audit_id": rec.audit_id,
        "filename": rec.filename,
        "policy_version_id": rec.policy_version_id,
        "policy_sha256": rec.policy_sha256,
        "actor_role": rec.actor_role,
        "approver_name": rec.approver_name,
        "extraction": {
            "supplier_gstin": ex.supplier_gstin,
            "buyer_gstin": ex.buyer_gstin,
            "invoice_no": ex.invoice_no,
            "invoice_date": ex.invoice_date,
            "hsn_code": ex.hsn_code,
            "taxable_value": round(float(ex.taxable_value), 2),
            "gst_rate": round(float(ex.gst_rate), 2),
            "cgst": round(float(ex.cgst), 2),
            "sgst": round(float(ex.sgst), 2),
            "igst": round(float(ex.igst), 2),
            "total_value": round(float(ex.total_value), 2),
            "rcm_applicable": bool(ex.rcm_applicable),
        },
        "verification": {
            "router_tier": v.router_tier,
            "decision": v.decision,
            "compliance_codes": list(v.compliance_codes),
            "itc_eligible": round(float(v.itc_eligible), 2),
            "itc_at_risk": round(float(v.itc_at_risk), 2),
            "rcm_cash_liability": round(float(v.rcm_cash_liability), 2),
            "effective_eval_date": v.effective_eval_date,
        },
    }
    return _canonical_sha256(payload)


def compute_reconciliation_sha256(rep: ReconciliationReport) -> str:
    payload = {
        "run_id": rep.run_id,
        "return_period": rep.return_period,
        "buyer_gstin": rep.buyer_gstin,
        "policy_version_id": rep.policy_version_id,
        "policy_sha256": rep.policy_sha256,
        "actor_role": rep.actor_role,
        "approver_name": rep.approver_name,
        "bucket_counts": dict(rep.bucket_counts),
        "total_pr_itc": round(float(rep.total_pr_itc), 2),
        "total_2b_itc": round(float(rep.total_2b_itc), 2),
        "itc_at_risk_bucket3": round(float(rep.itc_at_risk_bucket3), 2),
        "blocked_itc_sec17_5": round(float(rep.blocked_itc_sec17_5), 2),
        "rcm_table_4a3_tax": round(float(rep.rcm_table_4a3_tax), 2),
        "drc01c_variance_amount": round(float(rep.drc01c_variance_amount), 2),
        "drc01c_variance_pct": round(float(rep.drc01c_variance_pct), 2),
        "drc01c_triggered": bool(rep.drc01c_triggered),
        "rows": [r.model_dump(mode="json") for r in rep.rows],
    }
    return _canonical_sha256(payload)


@contextmanager
def _connect(*, immediate: bool = False) -> Iterator[sqlite3.Connection]:
    db_file = Path(get_active_db_path())
    db_file.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(
        str(db_file),
        timeout=15.0,
        isolation_level=None if immediate else "",
    )
    conn.row_factory = sqlite3.Row
    try:
        if immediate:
            conn.execute("BEGIN IMMEDIATE")
        yield conn
        if immediate:
            conn.execute("COMMIT")
        else:
            conn.commit()
    except Exception:
        if immediate:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
        else:
            conn.rollback()
        raise
    finally:
        conn.close()


def _ensure_db_initialized() -> None:
    resolved = str(Path(get_active_db_path()).resolve())
    if resolved in _INITIALIZED_DB_PATHS and Path(resolved).exists():
        return
    with _INIT_LOCK:
        if resolved in _INITIALIZED_DB_PATHS and Path(resolved).exists():
            return
        init_db()


def _get_policy_hash_conn(conn: sqlite3.Connection, version_id: str) -> str:
    row = conn.execute(
        "SELECT payload_json FROM policy_versions WHERE version_id = ?", (version_id,)
    ).fetchone()
    if not row:
        row = conn.execute(
            "SELECT payload_json FROM policy_versions WHERE is_active = 1 ORDER BY seq DESC LIMIT 1"
        ).fetchone()
    if not row:
        return GENESIS_HASH
    pv = PolicyVersion.model_validate_json(row["payload_json"])
    return pv.record_sha256 or compute_policy_version_sha256(pv)


def _seed_baseline_policy(conn: sqlite3.Connection) -> None:
    baseline = PolicyVersion(
        version_id="v1.0",
        seq=1,
        parent_version_id=None,
        title="GST 2.0 Statutory Baseline",
        notification_ref="56th GST Council / 22-Sep-2025",
        summary="Valid slabs 0/5/18/40% from 2025-09-22 (pre-reform 0/5/12/18/28%). RCM 5% GTA / 18% Import (30d), Rule 37 180d, Rule 88D DRC-01C >20% or >₹25L (₹1.00 rounding).",
        approved_by="Statutory Seed",
        approver_name="Statutory Seed",
        actor_role="partner_ca",
        approval_note="Immutable baseline policy ledger snapshot.",
        source_proposal_id=None,
        is_active=True,
        prev_policy_sha256=GENESIS_HASH,
        parameters=PolicyParameters(),
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    baseline.record_sha256 = compute_policy_version_sha256(baseline)
    conn.execute(
        """
        INSERT INTO policy_versions (version_id, seq, is_active, payload_json, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (baseline.version_id, baseline.seq, 1, baseline.model_dump_json(), baseline.created_at),
    )


def init_db() -> None:
    resolved = str(Path(get_active_db_path()).resolve())
    with _connect() as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS invoice_audits (
                audit_id TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                is_demo INTEGER NOT NULL DEFAULT 1,
                router_tier TEXT NOT NULL,
                decision TEXT NOT NULL,
                tokens_used INTEGER NOT NULL DEFAULT 0,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_audits_filename ON invoice_audits(filename);

            CREATE TABLE IF NOT EXISTS reconciliation_runs (
                run_id TEXT PRIMARY KEY,
                drc01c_triggered INTEGER NOT NULL DEFAULT 0,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS agent_resolutions (
                resolution_id TEXT PRIMARY KEY,
                target_type TEXT NOT NULL,
                target_id TEXT NOT NULL,
                artifact_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_resolutions_target ON agent_resolutions(target_type, target_id);

            CREATE TABLE IF NOT EXISTS policy_versions (
                version_id TEXT PRIMARY KEY,
                seq INTEGER NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 0,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS policy_proposals (
                proposal_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS reconciliation_datasets (
                slot INTEGER PRIMARY KEY CHECK (slot = 1),
                source_mode TEXT NOT NULL DEFAULT 'sample',
                pr_filename TEXT NOT NULL,
                gstr2b_filename TEXT NOT NULL,
                pr_csv_text TEXT NOT NULL,
                gstr2b_json_text TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )
        # Seed immutable baseline v1.0 if empty
        row = conn.execute("SELECT COUNT(*) AS cnt FROM policy_versions").fetchone()
        if not row or int(row["cnt"]) == 0:
            _seed_baseline_policy(conn)
    _INITIALIZED_DB_PATHS.add(resolved)


def reset_current_db() -> None:
    """Reset the active DB cleanly to baseline v1.0 with no audits, proposals, or custom recon data."""
    _ensure_db_initialized()
    with _connect(immediate=True) as conn:
        conn.execute("DELETE FROM invoice_audits")
        conn.execute("DELETE FROM reconciliation_runs")
        conn.execute("DELETE FROM agent_resolutions")
        conn.execute("DELETE FROM policy_proposals")
        conn.execute("DELETE FROM reconciliation_datasets")
        conn.execute("DELETE FROM policy_versions")
        _seed_baseline_policy(conn)


def cleanup_stale_session_dbs(session_dir: Path, max_age_seconds: int = 6 * 3600) -> int:
    """Best-effort removal of session SQLite DBs older than max_age_seconds. Never raises."""
    removed = 0
    try:
        root = Path(session_dir)
        if not root.exists() or not root.is_dir():
            return 0
        now = time.time()
        for entry in root.iterdir():
            try:
                if not entry.is_file() or entry.suffix != ".db":
                    continue
                if not _SESSION_DB_STEM_RE.fullmatch(entry.stem):
                    continue
                wal_path = entry.with_name(entry.name + "-wal")
                shm_path = entry.with_name(entry.name + "-shm")
                latest_mtime = entry.stat().st_mtime
                for side in (wal_path, shm_path):
                    if side.exists():
                        latest_mtime = max(latest_mtime, side.stat().st_mtime)
                if (now - latest_mtime) > max_age_seconds:
                    resolved = str(entry.resolve())
                    for target in (entry, wal_path, shm_path):
                        target.unlink(missing_ok=True)
                    with _INIT_LOCK:
                        _INITIALIZED_DB_PATHS.discard(resolved)
                    removed += 1
            except Exception:
                continue
    except Exception:
        return removed
    return removed


def _hydrate_audit_hashes(conn: sqlite3.Connection, rec: InvoiceAuditRecord) -> InvoiceAuditRecord:
    # Preserve stored digests verbatim so blanked/tampered hashes are detected rather than healed.
    return rec


def _hydrate_recon_hashes(conn: sqlite3.Connection, rep: ReconciliationReport) -> ReconciliationReport:
    # Preserve stored digests verbatim so blanked/tampered hashes are detected rather than healed.
    return rep


def save_audit(record: InvoiceAuditRecord) -> None:
    _ensure_db_initialized()
    with _connect() as conn:
        if not record.policy_sha256:
            record.policy_sha256 = _get_policy_hash_conn(conn, record.policy_version_id)
        record.record_sha256 = compute_invoice_audit_sha256(record)
        conn.execute(
            """
            INSERT OR REPLACE INTO invoice_audits
              (audit_id, filename, is_demo, router_tier, decision, tokens_used, payload_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.audit_id,
                record.filename,
                1 if record.is_demo else 0,
                record.verification.router_tier,
                record.verification.decision,
                record.tokens_used,
                record.model_dump_json(),
                record.created_at,
            ),
        )


def get_audit(audit_id: str) -> Optional[InvoiceAuditRecord]:
    _ensure_db_initialized()
    with _connect() as conn:
        row = conn.execute(
            "SELECT payload_json FROM invoice_audits WHERE audit_id = ?", (audit_id,)
        ).fetchone()
        if not row:
            return None
        return _hydrate_audit_hashes(conn, InvoiceAuditRecord.model_validate_json(row["payload_json"]))


def get_latest_audit_by_filename(filename: str) -> Optional[InvoiceAuditRecord]:
    _ensure_db_initialized()
    with _connect() as conn:
        row = conn.execute(
            "SELECT payload_json FROM invoice_audits WHERE filename = ? ORDER BY created_at DESC LIMIT 1",
            (filename,),
        ).fetchone()
        if not row:
            return None
        return _hydrate_audit_hashes(conn, InvoiceAuditRecord.model_validate_json(row["payload_json"]))


def list_audits(latest_per_filename: bool = True) -> list[InvoiceAuditRecord]:
    _ensure_db_initialized()
    with _connect() as conn:
        rows = conn.execute(
            "SELECT filename, payload_json FROM invoice_audits ORDER BY created_at DESC"
        ).fetchall()
        seen: set[str] = set()
        out: list[InvoiceAuditRecord] = []
        for r in rows:
            fn = r["filename"]
            if latest_per_filename and fn in seen:
                continue
            seen.add(fn)
            out.append(_hydrate_audit_hashes(conn, InvoiceAuditRecord.model_validate_json(r["payload_json"])))
    return out


def save_reconciliation(report: ReconciliationReport) -> None:
    _ensure_db_initialized()
    with _connect() as conn:
        if not report.policy_sha256:
            report.policy_sha256 = _get_policy_hash_conn(conn, report.policy_version_id)
        report.record_sha256 = compute_reconciliation_sha256(report)
        conn.execute(
            """
            INSERT OR REPLACE INTO reconciliation_runs
              (run_id, drc01c_triggered, payload_json, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (
                report.run_id,
                1 if report.drc01c_triggered else 0,
                report.model_dump_json(),
                report.created_at,
            ),
        )


def get_latest_reconciliation() -> Optional[ReconciliationReport]:
    _ensure_db_initialized()
    with _connect() as conn:
        row = conn.execute(
            "SELECT payload_json FROM reconciliation_runs ORDER BY created_at DESC LIMIT 1"
        ).fetchone()
        if not row:
            return None
        return _hydrate_recon_hashes(conn, ReconciliationReport.model_validate_json(row["payload_json"]))


def get_reconciliation(run_id: str) -> Optional[ReconciliationReport]:
    _ensure_db_initialized()
    with _connect() as conn:
        row = conn.execute(
            "SELECT payload_json FROM reconciliation_runs WHERE run_id = ?", (run_id,)
        ).fetchone()
        if not row:
            return None
        return _hydrate_recon_hashes(conn, ReconciliationReport.model_validate_json(row["payload_json"]))


def save_resolution(res: AgentResolution) -> None:
    _ensure_db_initialized()
    with _connect() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO agent_resolutions
              (resolution_id, target_type, target_id, artifact_type, payload_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                res.resolution_id,
                res.target_type,
                res.target_id,
                res.artifact_type,
                res.model_dump_json(),
                res.created_at,
            ),
        )


def get_resolutions_for_target(target_type: str, target_id: str) -> list[AgentResolution]:
    _ensure_db_initialized()
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT payload_json FROM agent_resolutions
            WHERE target_type = ? AND target_id = ?
            ORDER BY created_at DESC
            """,
            (target_type, target_id),
        ).fetchall()
    return [AgentResolution.model_validate_json(r["payload_json"]) for r in rows]


def get_latest_resolution_for_type(target_type: str) -> Optional[AgentResolution]:
    _ensure_db_initialized()
    with _connect() as conn:
        row = conn.execute(
            """
            SELECT payload_json FROM agent_resolutions
            WHERE target_type = ?
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (target_type,),
        ).fetchone()
    if not row:
        return None
    return AgentResolution.model_validate_json(row["payload_json"])


def save_active_recon_dataset(
    pr_csv_text: str,
    gstr2b_json_text: str,
    pr_filename: str = "custom_pr.csv",
    gstr2b_filename: str = "custom_gstr2b.json",
) -> None:
    _ensure_db_initialized()
    with _connect() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO reconciliation_datasets
              (slot, source_mode, pr_filename, gstr2b_filename, pr_csv_text, gstr2b_json_text, updated_at)
            VALUES (1, 'custom', ?, ?, ?, ?, ?)
            """,
            (
                pr_filename,
                gstr2b_filename,
                pr_csv_text,
                gstr2b_json_text,
                datetime.now(timezone.utc).isoformat(),
            ),
        )


def get_active_recon_dataset() -> Optional[dict[str, str]]:
    _ensure_db_initialized()
    with _connect() as conn:
        row = conn.execute(
            """
            SELECT source_mode, pr_filename, gstr2b_filename, pr_csv_text, gstr2b_json_text
            FROM reconciliation_datasets
            WHERE slot = 1
            """
        ).fetchone()
    if not row or row["source_mode"] != "custom":
        return None
    return {
        "source_mode": row["source_mode"],
        "pr_filename": row["pr_filename"],
        "gstr2b_filename": row["gstr2b_filename"],
        "pr_csv_text": row["pr_csv_text"],
        "gstr2b_json_text": row["gstr2b_json_text"],
    }


def clear_active_recon_dataset() -> None:
    _ensure_db_initialized()
    with _connect() as conn:
        conn.execute("DELETE FROM reconciliation_datasets WHERE slot = 1")


def get_active_policy() -> PolicyVersion:
    _ensure_db_initialized()
    with _connect() as conn:
        row = conn.execute(
            "SELECT payload_json FROM policy_versions WHERE is_active = 1 ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if not row:
            row = conn.execute(
                "SELECT payload_json FROM policy_versions ORDER BY seq ASC LIMIT 1"
            ).fetchone()
    pv = PolicyVersion.model_validate_json(row["payload_json"])
    pv.is_active = True
    return pv


def get_policy_version(version_id: str) -> Optional[PolicyVersion]:
    _ensure_db_initialized()
    with _connect() as conn:
        row = conn.execute(
            "SELECT is_active, payload_json FROM policy_versions WHERE version_id = ?",
            (version_id,),
        ).fetchone()
    if not row:
        return None
    pv = PolicyVersion.model_validate_json(row["payload_json"])
    pv.is_active = bool(row["is_active"])
    return pv


def list_policy_versions() -> list[PolicyVersion]:
    _ensure_db_initialized()
    with _connect() as conn:
        rows = conn.execute(
            "SELECT is_active, payload_json FROM policy_versions ORDER BY seq DESC"
        ).fetchall()
    out: list[PolicyVersion] = []
    for r in rows:
        pv = PolicyVersion.model_validate_json(r["payload_json"])
        pv.is_active = bool(r["is_active"])
        out.append(pv)
    return out


def create_next_policy_version(
    *,
    parent_version_id: str,
    title: str,
    notification_ref: str,
    summary: str,
    approved_by: str,
    approval_note: str,
    source_proposal_id: str,
    parameters: PolicyParameters,
    actor_role: str = "partner_ca",
) -> PolicyVersion:
    _ensure_db_initialized()
    with _connect(immediate=True) as conn:
        prev_row = conn.execute(
            "SELECT seq, payload_json FROM policy_versions ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if prev_row:
            prev_pv = PolicyVersion.model_validate_json(prev_row["payload_json"])
            next_seq = int(prev_row["seq"]) + 1
            prev_hash = prev_pv.record_sha256 or compute_policy_version_sha256(prev_pv)
        else:
            next_seq = 1
            prev_hash = GENESIS_HASH
        minor = next_seq - 1
        version_id = f"v1.{minor}"
        approver = (approved_by or "").strip() or "Partner CA"
        pv = PolicyVersion(
            version_id=version_id,
            seq=next_seq,
            parent_version_id=parent_version_id,
            title=title or f"Policy Update {version_id}",
            notification_ref=notification_ref,
            summary=summary,
            approved_by=approver,
            approver_name=approver,
            actor_role=actor_role,
            approval_note=approval_note,
            source_proposal_id=source_proposal_id,
            is_active=True,
            prev_policy_sha256=prev_hash,
            parameters=parameters,
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        pv.record_sha256 = compute_policy_version_sha256(pv)
        conn.execute("UPDATE policy_versions SET is_active = 0")
        conn.execute(
            """
            INSERT INTO policy_versions (version_id, seq, is_active, payload_json, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (pv.version_id, pv.seq, 1, pv.model_dump_json(), pv.created_at),
        )
    return pv


def activate_policy_version(version_id: str) -> PolicyVersion:
    _ensure_db_initialized()
    with _connect(immediate=True) as conn:
        row = conn.execute(
            "SELECT payload_json FROM policy_versions WHERE version_id = ?", (version_id,)
        ).fetchone()
        if not row:
            raise KeyError(f"Policy version '{version_id}' not found.")
        conn.execute("UPDATE policy_versions SET is_active = 0")
        conn.execute(
            "UPDATE policy_versions SET is_active = 1 WHERE version_id = ?", (version_id,)
        )
    pv = PolicyVersion.model_validate_json(row["payload_json"])
    pv.is_active = True
    return pv


def save_policy_proposal(prop: PolicyProposal) -> None:
    _ensure_db_initialized()
    with _connect(immediate=True) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO policy_proposals
              (proposal_id, status, payload_json, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (prop.proposal_id, prop.status, prop.model_dump_json(), prop.created_at),
        )


def get_policy_proposal(proposal_id: str) -> Optional[PolicyProposal]:
    _ensure_db_initialized()
    with _connect() as conn:
        row = conn.execute(
            "SELECT payload_json FROM policy_proposals WHERE proposal_id = ?", (proposal_id,)
        ).fetchone()
    if not row:
        return None
    return PolicyProposal.model_validate_json(row["payload_json"])


def list_policy_proposals() -> list[PolicyProposal]:
    _ensure_db_initialized()
    with _connect() as conn:
        rows = conn.execute(
            "SELECT payload_json FROM policy_proposals ORDER BY created_at DESC"
        ).fetchall()
    return [PolicyProposal.model_validate_json(r["payload_json"]) for r in rows]


def _norm_inv_key(inv_no: str) -> str:
    import re

    s = (inv_no or "").strip().upper()
    if not s:
        return ""
    s = re.sub(r"^(FY\s*)?20?\d{2}[-/]\d{2,4}[-/_]?", "", s)
    tokens = [t for t in re.split(r"[/\-_\s]+", s) if t]
    noise = {"INV", "INVOICE", "BILL", "TAX", "FY", "2024", "2025", "2026", "2027", "24", "25", "26", "27"}
    filtered = [t for t in tokens if t not in noise] or tokens
    last = filtered[-1]
    return str(int(last)) if last.isdigit() else "".join(filtered)


def get_dashboard_kpis() -> dict[str, Any]:
    audits = list_audits(latest_per_filename=True)
    recon = get_latest_reconciliation()
    active_pol = get_active_policy()
    proposals = list_policy_proposals()
    demo_audited_count = sum(1 for a in audits if a.is_demo)
    custom_audited_count = sum(1 for a in audits if not a.is_demo)
    itc_protected = sum(a.verification.itc_eligible for a in audits)
    itc_at_risk_invoices = sum(
        a.verification.itc_at_risk
        for a in audits
        if a.verification.decision == "BLOCK"
    )
    recon_b3_keys: set[tuple[str, str]] = set()
    recon_b3_risk = 0.0
    if recon:
        recon_b3_risk = float(recon.itc_at_risk_bucket3)
        for row in recon.rows:
            if row.bucket == "BUCKET_3_MISSING_IN_2B":
                k = ((row.supplier_gstin or "UNREGISTERED").strip().upper(), _norm_inv_key(row.pr_invoice_no or ""))
                if k[1]:
                    recon_b3_keys.add(k)
    dedup_invoice_risk = 0.0
    for a in audits:
        if a.verification.decision != "BLOCK":
            continue
        k = (
            (a.extraction.supplier_gstin or "UNREGISTERED").strip().upper(),
            _norm_inv_key(a.extraction.invoice_no or ""),
        )
        if k[1] and k in recon_b3_keys:
            continue
        dedup_invoice_risk += float(a.verification.itc_at_risk)
    total_itc_at_risk = recon_b3_risk + dedup_invoice_risk

    rcm_liability = sum(a.verification.rcm_cash_liability for a in audits)
    tier0_count = sum(1 for a in audits if a.verification.router_tier == "TIER_0_FAST_PATH")
    with _connect() as conn:
        res_rows = conn.execute("SELECT payload_json FROM agent_resolutions").fetchall()
    agent_tokens = sum(int(json.loads(r["payload_json"]).get("tokens_used", 0) or 0) for r in res_rows)
    policy_tokens = sum(int(p.tokens_used or 0) for p in proposals)
    total_tokens = sum(a.tokens_used for a in audits) + agent_tokens + policy_tokens
    return {
        "audited_count": len(audits),
        "demo_audited_count": demo_audited_count,
        "custom_audited_count": custom_audited_count,
        "itc_protected": round(itc_protected, 2),
        "itc_blocked_invoices": round(itc_at_risk_invoices, 2),
        "itc_at_risk_recon": round(recon_b3_risk, 2),
        "total_itc_at_risk": round(total_itc_at_risk, 2),
        "rcm_cash_liability": round(rcm_liability, 2),
        "tier0_fast_path_count": tier0_count,
        "llm_tokens_used": total_tokens,
        "drc01c_triggered": bool(recon.drc01c_triggered) if recon else False,
        "drc01c_variance": round(recon.drc01c_variance_amount, 2) if recon else 0.0,
        "active_policy_version": active_pol.version_id,
        "pending_policy_proposals": sum(1 for p in proposals if p.status == "PENDING"),
    }
