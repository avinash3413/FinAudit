"""One-Click CA Audit Pack (.zip) Builder — Pure Python Stdlib.

Generates a lightweight, print-ready audit bundle without native PDF dependencies:
1. audit_report.html              — Stripe-styled CA certificate (Print / Save as PDF)
2. deliverable.md                 — Re-hydrated Gemini 4 deliverable or deterministic memo
3. verification_certificate.json  — Machine-readable SHA-256 & policy-chain proof
"""

from __future__ import annotations

import html
import io
import json
import re
import zipfile
from datetime import datetime, timezone
from typing import Any, Optional

from app import db
from app.models import AgentResolution, InvoiceAuditRecord, PolicyVersion, ReconciliationReport


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else "—"), quote=True)


def _fmt_inr(val: float) -> str:
    n = float(val or 0.0)
    sign = "-" if n < 0 else ""
    return f"{sign}₹{abs(n):,.2f}"


def _safe_slug(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", (raw or "").strip()).strip("_")
    return cleaned[:48] or "record"


def _status_pill(status: str) -> str:
    st = (status or "INFO").upper()
    if st in ("PASS", "OK", "BUCKET_1_EXACT"):
        cls = "pill-pass"
    elif st in ("WARN", "WARN_BLOCK", "BUCKET_4_COMPLIANCE", "RCM_EXCLUDED"):
        cls = "pill-warn"
    elif st in ("FAIL", "BLOCK", "BUCKET_3_MISSING_IN_2B"):
        cls = "pill-block"
    else:
        cls = "pill-info"
    return f'<span class="pill {cls}">{_esc(st)}</span>'


def _html_shell(title: str, subtitle: str, badge_html: str, body_html: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{_esc(title)}</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet" />
  <style>
    :root {{
      --ink: #0A2540;
      --body: #3C4257;
      --muted: #697386;
      --border: #E3E8EE;
      --bg: #F6F9FC;
      --indigo: #635BFF;
      --pass: #0E9F6E;
      --block: #D92D20;
      --warn: #B54708;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 28px;
      background: var(--bg);
      color: var(--ink);
      font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
      font-size: 13px;
      line-height: 1.5;
      font-variant-numeric: tabular-nums;
    }}
    .sheet {{
      max-width: 960px;
      margin: 0 auto;
      background: #FFFFFF;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 32px 36px;
      box-shadow: 0 1px 3px rgba(15, 23, 42, 0.05);
    }}
    .topbar {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
      padding-bottom: 18px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 22px;
    }}
    .brand {{
      display: flex;
      align-items: center;
      gap: 10px;
      margin-bottom: 6px;
    }}
    .mark {{
      width: 28px;
      height: 28px;
      flex-shrink: 0;
      display: flex;
      align-items: center;
      justify-content: center;
    }}
    h1 {{ font-size: 20px; font-weight: 700; margin: 0; letter-spacing: -0.02em; }}
    h2 {{
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
      margin: 24px 0 10px;
    }}
    .sub {{ font-size: 12px; color: var(--muted); margin: 2px 0 0; }}
    .actions {{ display: flex; align-items: center; gap: 8px; }}
    .print-btn {{
      background: var(--ink);
      color: #FFFFFF;
      border: 1px solid var(--ink);
      border-radius: 6px;
      padding: 7px 14px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      border: 1px solid var(--border);
      border-radius: 8px;
      overflow: hidden;
      margin-bottom: 18px;
    }}
    .kpi {{ padding: 14px 16px; border-right: 1px solid var(--border); }}
    .kpi:last-child {{ border-right: none; }}
    .kpi-label {{
      font-size: 10px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
    }}
    .kpi-val {{
      font-family: 'JetBrains Mono', monospace;
      font-size: 18px;
      font-weight: 700;
      margin-top: 4px;
    }}
    .mono {{ font-family: 'JetBrains Mono', ui-monospace, monospace; font-variant-numeric: tabular-nums; }}
    .grid-2 {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; }}
    .kv {{
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 9px 12px;
      background: #F8FAFC;
    }}
    .kv-k {{ font-size: 10px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }}
    .kv-v {{ font-family: 'JetBrains Mono', monospace; font-size: 11px; color: var(--ink); margin-top: 2px; word-break: break-all; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
    th, td {{ border-bottom: 1px solid var(--border); padding: 8px 10px; text-align: left; vertical-align: top; }}
    th {{
      background: #F8FAFC;
      font-size: 10px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted);
      font-weight: 600;
    }}
    td.num, th.num {{ text-align: right; font-family: 'JetBrains Mono', monospace; }}
    .pill {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 9999px;
      font-family: 'JetBrains Mono', monospace;
      font-size: 10px;
      font-weight: 600;
      border: 1px solid var(--border);
    }}
    .pill-pass {{ background: rgba(14, 159, 110, 0.08); color: var(--pass); border-color: rgba(14, 159, 110, 0.3); }}
    .pill-block {{ background: rgba(217, 45, 32, 0.08); color: var(--block); border-color: rgba(217, 45, 32, 0.3); }}
    .pill-warn {{ background: rgba(181, 71, 8, 0.08); color: var(--warn); border-color: rgba(181, 71, 8, 0.3); }}
    .pill-info {{ background: rgba(99, 91, 255, 0.08); color: #5249F5; border-color: rgba(99, 91, 255, 0.25); }}
    .hash-box {{
      background: #F8FAFC;
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 12px 14px;
      font-family: 'JetBrains Mono', monospace;
      font-size: 11px;
      color: var(--body);
    }}
    .hash-row {{ display: flex; justify-content: space-between; gap: 16px; padding: 3px 0; border-bottom: 1px dashed var(--border); }}
    .hash-row:last-child {{ border-bottom: none; }}
    .stale-warning {{
      background: rgba(181, 71, 8, 0.08);
      border: 1px solid rgba(181, 71, 8, 0.35);
      border-radius: 6px;
      padding: 10px 12px;
      margin-bottom: 10px;
      font-size: 12px;
      font-weight: 600;
      color: var(--warn);
    }}
    .tamper-warning {{
      background: rgba(217, 45, 32, 0.09);
      border: 1px solid rgba(217, 45, 32, 0.45);
      border-radius: 6px;
      padding: 11px 14px;
      margin-bottom: 14px;
      font-size: 12px;
      font-weight: 700;
      color: var(--block);
    }}
    .deliverable {{
      white-space: pre-wrap;
      background: #F8FAFC;
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 14px;
      font-family: 'JetBrains Mono', monospace;
      font-size: 11px;
      line-height: 1.5;
      color: var(--body);
    }}
    .footer {{
      margin-top: 26px;
      padding-top: 14px;
      border-top: 1px solid var(--border);
      display: flex;
      justify-content: space-between;
      font-size: 11px;
      color: var(--muted);
    }}
    @media print {{
      body {{ background: #FFFFFF; padding: 0; }}
      .sheet {{ border: none; box-shadow: none; padding: 0; max-width: 100%; }}
      .print-btn {{ display: none !important; }}
    }}
  </style>
</head>
<body>
  <div class="sheet">
    <div class="topbar">
      <div>
        <div class="brand">
          <div class="mark" aria-hidden="true">
            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="28" height="28" fill="none">
              <rect width="24" height="24" rx="5.5" fill="#0A2540"/>
              <path d="M6.5 16.5V7.5C6.5 6.94772 6.94772 6.5 7.5 6.5H15.5" stroke="#FFFFFF" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
              <path d="M9.5 10.5H13.5" stroke="#A5B4FC" stroke-width="1.75" stroke-linecap="round"/>
              <path d="M10 14.5L12.5 17L17.5 11.5" stroke="#00D4B6" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
          </div>
          <div>
            <h1>{_esc(title)}</h1>
            <p class="sub">{_esc(subtitle)}</p>
          </div>
        </div>
      </div>
      <div class="actions">
        {badge_html}
        <button class="print-btn" onclick="window.print()">Print / Save as PDF</button>
      </div>
    </div>
    {body_html}
    <div class="footer">
      <span>FinAudit Neuro-Symbolic GST Compliance Engine · Region: asia-south1</span>
      <span class="mono">Generated {_esc(datetime.now(timezone.utc).isoformat())}</span>
    </div>
  </div>
</body>
</html>
"""


def _build_invoice_memo_md(rec: InvoiceAuditRecord, pol: Optional[PolicyVersion], chain_valid: bool) -> str:
    ex = rec.extraction
    v = rec.verification
    lines = [
        f"# FinAudit Deterministic GST Audit Certificate — {ex.invoice_no or rec.filename}",
        "",
        f"- **Audit ID:** `{rec.audit_id}`",
        f"- **Decision:** **{v.decision}** (`{v.router_tier}`)",
        f"- **Supplier:** {ex.supplier_name} (`{ex.supplier_gstin or ex.supplier_gstin_raw or 'UNREGISTERED'}`)",
        f"- **Invoice Date / HSN:** `{ex.invoice_date}` / `{ex.hsn_code}` ({ex.gst_rate}%)",
        f"- **Taxable / Total Printed:** {_fmt_inr(ex.taxable_value)} / {_fmt_inr(ex.total_value)}",
        f"- **Eligible ITC:** {_fmt_inr(v.itc_eligible)} | **ITC at Risk:** {_fmt_inr(v.itc_at_risk)} | **RCM Cash Due:** {_fmt_inr(v.rcm_cash_liability)}",
        f"- **Policy Version:** `{rec.policy_version_id}` (Hash Chain Valid: `{chain_valid}`)",
        f"- **Maker-Checker Sign-Off:** `{rec.approver_name}` (`{rec.actor_role}`)",
        f"- **Record SHA-256:** `{rec.record_sha256}`",
        f"- **Policy SHA-256:** `{rec.policy_sha256}`",
        f"- **Prev Policy SHA-256:** `{pol.prev_policy_sha256 if pol else db.GENESIS_HASH}`",
        "",
        "## Deterministic Python Verification Checks",
        "",
    ]
    for c in v.checks:
        lines.append(f"- **[{c.status}] {c.title}** (`{c.code or c.check_id}`): {c.summary}")
    return "\n".join(lines) + "\n"


def _build_recon_memo_md(rep: ReconciliationReport, pol: Optional[PolicyVersion], chain_valid: bool) -> str:
    lines = [
        f"# FinAudit PR vs GSTR-2B Reconciliation Certificate — {rep.run_id}",
        "",
        f"- **Return Period:** `{rep.return_period}` | **Buyer GSTIN:** `{rep.buyer_gstin}`",
        f"- **PR Eligible ITC:** {_fmt_inr(rep.total_pr_itc)} | **GSTR-2B ITC:** {_fmt_inr(rep.total_2b_itc)}",
        f"- **Variance (DRC-01C):** {_fmt_inr(rep.drc01c_variance_amount)} (+{rep.drc01c_variance_pct:.2f}%) | Triggered: `{rep.drc01c_triggered}`",
        f"- **Bucket 3 Missing in 2B:** {_fmt_inr(rep.itc_at_risk_bucket3)} | **Sec 17(5) Blocked:** {_fmt_inr(rep.blocked_itc_sec17_5)} | **RCM 4(A)(3) Excluded:** {_fmt_inr(rep.rcm_table_4a3_tax)}",
        f"- **Policy Version:** `{rep.policy_version_id}` (Hash Chain Valid: `{chain_valid}`)",
        f"- **Maker-Checker Sign-Off:** `{rep.approver_name}` (`{rep.actor_role}`)",
        f"- **Record SHA-256:** `{rep.record_sha256}`",
        f"- **Policy SHA-256:** `{rep.policy_sha256}`",
        f"- **Prev Policy SHA-256:** `{pol.prev_policy_sha256 if pol else db.GENESIS_HASH}`",
        "",
        "## Bucket Counts",
        "",
    ]
    for k, v in rep.bucket_counts.items():
        lines.append(f"- `{k}`: **{v}**")
    return "\n".join(lines) + "\n"


def _make_zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, content in files.items():
            zf.writestr(arcname, content.encode("utf-8"))
    return buf.getvalue()


def build_invoice_audit_pack(audit_id: str) -> tuple[bytes, str]:
    rec = db.get_audit(audit_id)
    if not rec:
        raise KeyError(f"Audit record '{audit_id}' not found.")

    versions = db.list_policy_versions()
    chain_valid, chain_errors = db.verify_policy_hash_chain(versions)
    pol = db.get_policy_version(rec.policy_version_id) or db.get_active_policy()

    expected_record_sha256 = db.compute_invoice_audit_sha256(rec)
    record_hash_valid = bool(rec.record_sha256) and (rec.record_sha256 == expected_record_sha256)
    policy_hash_valid = bool(
        pol is not None
        and rec.policy_sha256
        and pol.record_sha256
        and rec.policy_sha256 == pol.record_sha256
    )
    integrity_errors: list[str] = list(chain_errors)
    if not record_hash_valid:
        integrity_errors.append(
            f"record_sha256 mismatch (stored {(rec.record_sha256 or 'empty')[:12]}…, "
            f"recomputed {expected_record_sha256[:12]}…)"
        )
    if not policy_hash_valid:
        integrity_errors.append(
            f"policy_sha256 mismatch against stored policy {rec.policy_version_id}"
        )
    record_integrity_valid = bool(record_hash_valid and policy_hash_valid and chain_valid)

    resolutions = db.get_resolutions_for_target("invoice", audit_id)
    latest_res: Optional[AgentResolution] = resolutions[0] if resolutions else None

    ex = rec.extraction
    v = rec.verification
    dpdp_info = {
        "enabled": latest_res.dpdp_shield_enabled if latest_res else True,
        "pii_masked_count": latest_res.pii_masked_count if latest_res else 0,
        "pii_counts_by_type": latest_res.pii_counts_by_type if latest_res else {},
        "region": "asia-south1",
    }

    has_raw_ai = bool(latest_res and latest_res.markdown_output.strip())
    res_policy_ver = (latest_res.policy_version_id or "v1.0") if (has_raw_ai and latest_res) else None
    deliverable_stale = bool(has_raw_ai and res_policy_ver != rec.policy_version_id)
    has_current_ai = bool(has_raw_ai and not deliverable_stale)

    stale_banner_html = ""
    if deliverable_stale and latest_res is not None:
        stale_msg = (
            f"STALE POLICY WARNING: Draft below was generated under Policy {res_policy_ver}, "
            f"which does not match active certificate Policy {rec.policy_version_id} "
            f"(current deterministic verdict: {v.decision}). Regenerate via Investigate & Resolve before filing."
        )
        deliverable_md = (
            f"> **{stale_msg}**\n\n"
            + _build_invoice_memo_md(rec, pol, chain_valid)
            + f"\n---\n\n## Superseded Draft (Generated under Policy {res_policy_ver} — Stale)\n\n"
            + latest_res.markdown_output
        )
        stale_banner_html = f'<div class="stale-warning">{_esc(stale_msg)}</div>\n    '
    elif has_current_ai and latest_res is not None:
        deliverable_md = latest_res.markdown_output
    else:
        deliverable_md = _build_invoice_memo_md(rec, pol, chain_valid)

    tamper_banner_html = ""
    if not record_integrity_valid:
        tamper_msg = (
            "TAMPER ALERT: Cryptographic integrity verification failed — "
            + "; ".join(integrity_errors)
            + ". Do NOT rely on or file this certificate without forensic investigation."
        )
        deliverable_md = f"> **{tamper_msg}**\n\n" + deliverable_md
        tamper_banner_html = f'<div class="tamper-warning">{_esc(tamper_msg)}</div>\n    '

    certificate = {
        "schema_version": "1.0",
        "certificate_type": "FINAUDIT_INVOICE_AUDIT_CERTIFICATE",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "audit_id": rec.audit_id,
        "filename": rec.filename,
        "invoice_no": ex.invoice_no,
        "policy_version_id": rec.policy_version_id,
        "record_sha256": rec.record_sha256,
        "expected_record_sha256": expected_record_sha256,
        "policy_sha256": rec.policy_sha256,
        "prev_policy_sha256": pol.prev_policy_sha256 if pol else db.GENESIS_HASH,
        "record_hash_valid": record_hash_valid,
        "policy_hash_valid": policy_hash_valid,
        "record_integrity_valid": record_integrity_valid,
        "policy_chain_valid": chain_valid,
        "policy_chain_errors": chain_errors,
        "integrity_errors": integrity_errors,
        "actor_role": rec.actor_role,
        "approver_name": rec.approver_name,
        "dpdp_shield": dpdp_info,
        "has_ai_deliverable": has_current_ai,
        "has_current_ai_deliverable": has_current_ai,
        "deliverable_stale": deliverable_stale,
        "deliverable_policy_version_id": res_policy_ver,
        "extraction_summary": ex.model_dump(exclude={"bounding_boxes"}),
        "verification_results": v.model_dump(),
    }

    checks_rows = "\n".join(
        f"<tr><td>{_status_pill(c.status)}</td><td><strong>{_esc(c.title)}</strong><div class='mono' style='font-size:10px;color:#697386'>{_esc(c.code or c.check_id)}</div></td><td>{_esc(c.summary)}</td></tr>"
        for c in v.checks
    )

    chain_status_label = (
        "VERIFIED ✓"
        if record_integrity_valid
        else ("CHAIN INTACT (RECORD TAMPERED ✗)" if chain_valid else "TAMPER ALERT ✗")
    )
    record_status_label = "VERIFIED ✓" if record_hash_valid else "TAMPER ALERT ✗"

    body_html = f"""
    {tamper_banner_html}<div class="kpi-grid">
      <div class="kpi"><div class="kpi-label">ITC Eligible</div><div class="kpi-val" style="color:#0E9F6E">{_esc(_fmt_inr(v.itc_eligible))}</div></div>
      <div class="kpi"><div class="kpi-label">ITC At Risk</div><div class="kpi-val" style="color:#D92D20">{_esc(_fmt_inr(v.itc_at_risk))}</div></div>
      <div class="kpi"><div class="kpi-label">RCM Cash Due</div><div class="kpi-val" style="color:#B54708">{_esc(_fmt_inr(v.rcm_cash_liability))}</div></div>
      <div class="kpi"><div class="kpi-label">Policy Version</div><div class="kpi-val">{_esc(rec.policy_version_id)}</div></div>
    </div>

    <h2>Invoice &amp; Maker-Checker Metadata</h2>
    <div class="grid-2">
      <div class="kv"><div class="kv-k">Supplier</div><div class="kv-v">{_esc(ex.supplier_name)}</div></div>
      <div class="kv"><div class="kv-k">Supplier GSTIN</div><div class="kv-v">{_esc(ex.supplier_gstin or ex.supplier_gstin_raw or 'UNREGISTERED')}</div></div>
      <div class="kv"><div class="kv-k">Invoice No / Date</div><div class="kv-v">{_esc(ex.invoice_no)} · {_esc(ex.invoice_date)}</div></div>
      <div class="kv"><div class="kv-k">HSN / Rate / Printed Total</div><div class="kv-v">{_esc(ex.hsn_code)} · {_esc(ex.gst_rate)}% · {_esc(_fmt_inr(ex.total_value))}</div></div>
      <div class="kv"><div class="kv-k">Actor Role / Approver</div><div class="kv-v">{_esc(rec.approver_name)} ({_esc(rec.actor_role)})</div></div>
      <div class="kv"><div class="kv-k">DPDP PII Shield</div><div class="kv-v">{'ON' if dpdp_info['enabled'] else 'OFF'} · {dpdp_info['pii_masked_count']} PII field(s) masked · asia-south1</div></div>
    </div>

    <h2>Deterministic Verification Proof ({_esc(v.router_tier)})</h2>
    <table>
      <thead><tr><th style="width:95px">Status</th><th style="width:240px">Check</th><th>Summary</th></tr></thead>
      <tbody>{checks_rows}</tbody>
    </table>

    <h2>Tamper-Evident Cryptographic Audit Proof</h2>
    <div class="hash-box">
      <div class="hash-row"><span>record_sha256</span><span>{_esc(rec.record_sha256)}</span></div>
      <div class="hash-row"><span>record_integrity</span><span>{record_status_label}</span></div>
      <div class="hash-row"><span>policy_sha256 ({_esc(rec.policy_version_id)})</span><span>{_esc(rec.policy_sha256)}</span></div>
      <div class="hash-row"><span>prev_policy_sha256</span><span>{_esc(pol.prev_policy_sha256 if pol else db.GENESIS_HASH)}</span></div>
      <div class="hash-row"><span>policy_hash_chain</span><span>{chain_status_label}</span></div>
    </div>

    <h2>Deliverable Work Product (Re-Hydrated Locally)</h2>
    {stale_banner_html}<div class="deliverable">{_esc(deliverable_md)}</div>
    """

    report_html = _html_shell(
        title=f"CA Audit Certificate — {ex.invoice_no or rec.filename}",
        subtitle=f"Audit ID: {rec.audit_id} · Model: {rec.model_used} · {rec.tokens_used} tokens",
        badge_html=_status_pill(v.decision),
        body_html=body_html,
    )

    zip_bytes = _make_zip(
        {
            "audit_report.html": report_html,
            "deliverable.md": deliverable_md,
            "verification_certificate.json": json.dumps(certificate, indent=2),
        }
    )
    zip_name = f"finaudit_ca_pack_{_safe_slug(ex.invoice_no or rec.audit_id)}.zip"
    return zip_bytes, zip_name


def build_reconciliation_audit_pack(run_id: str) -> tuple[bytes, str]:
    rep = db.get_reconciliation(run_id)
    if not rep:
        raise KeyError(f"Reconciliation run '{run_id}' not found.")

    versions = db.list_policy_versions()
    chain_valid, chain_errors = db.verify_policy_hash_chain(versions)
    pol = db.get_policy_version(rep.policy_version_id) or db.get_active_policy()

    expected_record_sha256 = db.compute_reconciliation_sha256(rep)
    record_hash_valid = bool(rep.record_sha256) and (rep.record_sha256 == expected_record_sha256)
    policy_hash_valid = bool(
        pol is not None
        and rep.policy_sha256
        and pol.record_sha256
        and rep.policy_sha256 == pol.record_sha256
    )
    integrity_errors: list[str] = list(chain_errors)
    if not record_hash_valid:
        integrity_errors.append(
            f"record_sha256 mismatch (stored {(rep.record_sha256 or 'empty')[:12]}…, "
            f"recomputed {expected_record_sha256[:12]}…)"
        )
    if not policy_hash_valid:
        integrity_errors.append(
            f"policy_sha256 mismatch against stored policy {rep.policy_version_id}"
        )
    record_integrity_valid = bool(record_hash_valid and policy_hash_valid and chain_valid)

    resolutions = db.get_resolutions_for_target("reconciliation", run_id)
    latest_res: Optional[AgentResolution] = resolutions[0] if resolutions else None
    if latest_res is None:
        fallback_res = db.get_latest_resolution_for_type("reconciliation")
        if (
            fallback_res
            and fallback_res.markdown_output.strip()
            and (fallback_res.policy_version_id or "v1.0") != rep.policy_version_id
        ):
            prev_rep = db.get_reconciliation(fallback_res.target_id)
            same_dataset = (
                prev_rep is not None
                and prev_rep.dataset_source == rep.dataset_source
                and prev_rep.pr_filename == rep.pr_filename
                and prev_rep.gstr2b_filename == rep.gstr2b_filename
                and prev_rep.pr_row_count == rep.pr_row_count
                and prev_rep.gstr2b_row_count == rep.gstr2b_row_count
            )
            if same_dataset:
                latest_res = fallback_res

    dpdp_info = {
        "enabled": latest_res.dpdp_shield_enabled if latest_res else True,
        "pii_masked_count": latest_res.pii_masked_count if latest_res else 0,
        "pii_counts_by_type": latest_res.pii_counts_by_type if latest_res else {},
        "region": "asia-south1",
    }

    has_raw_ai = bool(latest_res and latest_res.markdown_output.strip())
    res_policy_ver = (latest_res.policy_version_id or "v1.0") if (has_raw_ai and latest_res) else None
    deliverable_stale = bool(has_raw_ai and res_policy_ver != rep.policy_version_id)
    has_current_ai = bool(has_raw_ai and not deliverable_stale)

    stale_banner_html = ""
    if deliverable_stale and latest_res is not None:
        stale_msg = (
            f"STALE POLICY WARNING: Draft below was generated under Policy {res_policy_ver}, "
            f"which does not match active reconciliation Policy {rep.policy_version_id}. "
            f"Regenerate DRC-01C Part B draft before filing."
        )
        deliverable_md = (
            f"> **{stale_msg}**\n\n"
            + _build_recon_memo_md(rep, pol, chain_valid)
            + f"\n---\n\n## Superseded Draft (Generated under Policy {res_policy_ver} — Stale)\n\n"
            + latest_res.markdown_output
        )
        stale_banner_html = f'<div class="stale-warning">{_esc(stale_msg)}</div>\n    '
    elif has_current_ai and latest_res is not None:
        deliverable_md = latest_res.markdown_output
    else:
        deliverable_md = _build_recon_memo_md(rep, pol, chain_valid)

    tamper_banner_html = ""
    if not record_integrity_valid:
        tamper_msg = (
            "TAMPER ALERT: Cryptographic integrity verification failed — "
            + "; ".join(integrity_errors)
            + ". Do NOT rely on or file this certificate without forensic investigation."
        )
        deliverable_md = f"> **{tamper_msg}**\n\n" + deliverable_md
        tamper_banner_html = f'<div class="tamper-warning">{_esc(tamper_msg)}</div>\n    '

    certificate = {
        "schema_version": "1.0",
        "certificate_type": "FINAUDIT_RECONCILIATION_AUDIT_CERTIFICATE",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "run_id": rep.run_id,
        "return_period": rep.return_period,
        "buyer_gstin": rep.buyer_gstin,
        "policy_version_id": rep.policy_version_id,
        "record_sha256": rep.record_sha256,
        "expected_record_sha256": expected_record_sha256,
        "policy_sha256": rep.policy_sha256,
        "prev_policy_sha256": pol.prev_policy_sha256 if pol else db.GENESIS_HASH,
        "record_hash_valid": record_hash_valid,
        "policy_hash_valid": policy_hash_valid,
        "record_integrity_valid": record_integrity_valid,
        "policy_chain_valid": chain_valid,
        "policy_chain_errors": chain_errors,
        "integrity_errors": integrity_errors,
        "actor_role": rep.actor_role,
        "approver_name": rep.approver_name,
        "dpdp_shield": dpdp_info,
        "has_ai_deliverable": has_current_ai,
        "has_current_ai_deliverable": has_current_ai,
        "deliverable_stale": deliverable_stale,
        "deliverable_policy_version_id": res_policy_ver,
        "verification_results": rep.model_dump(exclude={"rows"}),
        "bucket_counts": rep.bucket_counts,
    }

    rows_html = "\n".join(
        f"""<tr>
          <td>{_status_pill(r.bucket)}</td>
          <td><strong>{_esc(r.supplier_name)}</strong><div class="mono" style="font-size:10px;color:#697386">{_esc(r.pr_invoice_no or r.gstr2b_invoice_no)} · {_esc(r.supplier_gstin)}</div></td>
          <td class="num">{_esc(_fmt_inr(r.pr_total_tax))}</td>
          <td class="num">{_esc(_fmt_inr(r.g2b_total_tax))}</td>
          <td class="num">{_esc(_fmt_inr(r.tax_variance))}</td>
          <td class="mono" style="font-size:10px">{_esc(', '.join(r.flags) or '—')}</td>
        </tr>"""
        for r in rep.rows
    )

    chain_status_label = (
        "VERIFIED ✓"
        if record_integrity_valid
        else ("CHAIN INTACT (RECORD TAMPERED ✗)" if chain_valid else "TAMPER ALERT ✗")
    )
    record_status_label = "VERIFIED ✓" if record_hash_valid else "TAMPER ALERT ✗"

    body_html = f"""
    {tamper_banner_html}<div class="kpi-grid">
      <div class="kpi"><div class="kpi-label">PR Total ITC</div><div class="kpi-val">{_esc(_fmt_inr(rep.total_pr_itc))}</div></div>
      <div class="kpi"><div class="kpi-label">GSTR-2B ITC</div><div class="kpi-val" style="color:#0E9F6E">{_esc(_fmt_inr(rep.total_2b_itc))}</div></div>
      <div class="kpi"><div class="kpi-label">DRC-01C Gap</div><div class="kpi-val" style="color:#D92D20">{_esc(_fmt_inr(rep.drc01c_variance_amount))}</div></div>
      <div class="kpi"><div class="kpi-label">Policy Version</div><div class="kpi-val">{_esc(rep.policy_version_id)}</div></div>
    </div>

    <h2>Reconciliation &amp; Maker-Checker Metadata</h2>
    <div class="grid-2">
      <div class="kv"><div class="kv-k">Buyer GSTIN / Return Period</div><div class="kv-v">{_esc(rep.buyer_gstin)} · {_esc(rep.return_period)}</div></div>
      <div class="kv"><div class="kv-k">Variance % / DRC-01C Status</div><div class="kv-v">+{_esc(f'{rep.drc01c_variance_pct:.2f}')}% · {'TRIGGERED (7d Reply)' if rep.drc01c_triggered else 'CLEAR'}</div></div>
      <div class="kv"><div class="kv-k">Actor Role / Approver</div><div class="kv-v">{_esc(rep.approver_name)} ({_esc(rep.actor_role)})</div></div>
      <div class="kv"><div class="kv-k">DPDP PII Shield</div><div class="kv-v">{'ON' if dpdp_info['enabled'] else 'OFF'} · {dpdp_info['pii_masked_count']} PII field(s) masked · asia-south1</div></div>
    </div>

    <h2>4-Bucket PR vs GSTR-2B Breakdown ({len(rep.rows)} Rows)</h2>
    <table>
      <thead><tr><th>Bucket</th><th>Supplier / Invoice</th><th class="num">PR Tax</th><th class="num">2B Tax</th><th class="num">Variance</th><th>Flags</th></tr></thead>
      <tbody>{rows_html}</tbody>
    </table>

    <h2>Tamper-Evident Cryptographic Audit Proof</h2>
    <div class="hash-box">
      <div class="hash-row"><span>record_sha256</span><span>{_esc(rep.record_sha256)}</span></div>
      <div class="hash-row"><span>record_integrity</span><span>{record_status_label}</span></div>
      <div class="hash-row"><span>policy_sha256 ({_esc(rep.policy_version_id)})</span><span>{_esc(rep.policy_sha256)}</span></div>
      <div class="hash-row"><span>prev_policy_sha256</span><span>{_esc(pol.prev_policy_sha256 if pol else db.GENESIS_HASH)}</span></div>
      <div class="hash-row"><span>policy_hash_chain</span><span>{chain_status_label}</span></div>
    </div>

    <h2>DRC-01C Part B Deliverable (Re-Hydrated Locally)</h2>
    {stale_banner_html}<div class="deliverable">{_esc(deliverable_md)}</div>
    """

    report_html = _html_shell(
        title=f"CA Reconciliation Certificate — {rep.return_period}",
        subtitle=f"Run ID: {rep.run_id} · PR Rows: {rep.pr_row_count} vs GSTR-2B Rows: {rep.gstr2b_row_count}",
        badge_html=_status_pill("BLOCK" if rep.drc01c_triggered else "PASS"),
        body_html=body_html,
    )

    zip_bytes = _make_zip(
        {
            "audit_report.html": report_html,
            "deliverable.md": deliverable_md,
            "verification_certificate.json": json.dumps(certificate, indent=2),
        }
    )
    zip_name = f"finaudit_recon_pack_{_safe_slug(rep.run_id)}.zip"
    return zip_bytes, zip_name
