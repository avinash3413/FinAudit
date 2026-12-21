"""Pydantic v2 data contracts shared across extraction, verification, recon, agent, and API."""

from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, Field


class BBoxField(BaseModel):
    field_name: str = Field(
        description="Canonical field key such as supplier_gstin, supplier_name, invoice_no, invoice_date, hsn_code, taxable_value, gst_rate, cgst_sgst_igst, total_value."
    )
    label: str = Field(description="Human-readable label for UI display.")
    value: str = Field(description="Exact printed value inside the box.")
    box_2d: list[int] = Field(
        description="Normalized bounding box [ymin, xmin, ymax, xmax] scaled to 0..1000."
    )
    status: Literal["ok", "warn", "error"] = "ok"


class LineItem(BaseModel):
    sl: int = 1
    description: str = ""
    hsn_code: str = ""
    qty: float = 1.0
    unit: str = "NOS"
    rate: float = 0.0
    taxable_value: float = 0.0
    gst_rate: float = 0.0
    cgst: float = 0.0
    sgst: float = 0.0
    igst: float = 0.0


class InvoiceExtraction(BaseModel):
    is_tax_invoice: bool = Field(
        default=True,
        description="True ONLY if the document is an actual commercial/tax invoice, credit/debit note, bill of supply, or transport consignment/lorry receipt. False for random photos, logos/mascots, memes, blank pages, quotes, or POs.",
    )
    document_rejection_reason: Optional[str] = Field(
        default=None,
        description="Concise reason when is_tax_invoice is False.",
    )
    supplier_gstin: Optional[str] = Field(
        default=None,
        description="Exact 15-character supplier GSTIN as printed (DO NOT auto-correct check digits). Null if unregistered or foreign.",
    )
    supplier_gstin_raw: Optional[str] = Field(
        default=None,
        description="Raw text printed in the supplier GSTIN slot, e.g. 'UNREGISTERED' or foreign note.",
    )
    supplier_name: str = ""
    supplier_country: str = Field(
        default="IN",
        description="ISO-2 country code of supplier, e.g. 'IN' or 'US'.",
    )
    supplier_pan: Optional[str] = Field(
        default=None,
        description="Printed 10-char PAN or raw PAN string if shown on the invoice.",
    )
    supplier_email: Optional[str] = Field(
        default=None,
        description="Printed supplier contact/billing email if visible.",
    )
    supplier_phone: Optional[str] = Field(
        default=None,
        description="Printed supplier/customer phone or mobile number if visible.",
    )
    bank_account: Optional[str] = Field(
        default=None,
        description="Printed bank account number for remittance if visible.",
    )
    bank_ifsc: Optional[str] = Field(
        default=None,
        description="Printed bank IFSC code if visible.",
    )
    upi_id: Optional[str] = Field(
        default=None,
        description="Printed UPI VPA handle (e.g. name@bank) if visible.",
    )
    buyer_gstin: Optional[str] = None
    buyer_name: str = ""
    doc_type: str = Field(default="INV", description="INV, CN, or DN.")
    invoice_no: str = ""
    invoice_date: str = Field(
        default="", description="Invoice date normalized to YYYY-MM-DD."
    )
    hsn_code: str = Field(default="", description="Primary HSN or SAC code.")
    taxable_value: float = 0.0
    gst_rate: float = 0.0
    cgst: float = 0.0
    sgst: float = 0.0
    igst: float = 0.0
    total_value: float = Field(
        default=0.0,
        description="Exact printed Grand Total / Total Invoice Value (DO NOT recalculate or fix math errors).",
    )
    rcm_applicable: bool = False
    has_qr: bool = False
    irn: Optional[str] = None
    line_items: list[LineItem] = Field(default_factory=list)
    bounding_boxes: list[BBoxField] = Field(default_factory=list)


class CheckResult(BaseModel):
    check_id: str
    title: str
    status: Literal["PASS", "WARN", "FAIL", "INFO"]
    code: Optional[str] = None
    summary: str
    details: dict[str, Any] = Field(default_factory=dict)
    linked_field: Optional[str] = None


class VerificationReport(BaseModel):
    router_tier: Literal["TIER_0_FAST_PATH", "TIER_2_MULTIMODAL", "TIER_3_HUMAN_REVIEW"]
    escalated_from: Optional[str] = None
    decision: Literal["PASS", "WARN_BLOCK", "BLOCK"]
    compliance_codes: list[str] = Field(default_factory=list)
    checks: list[CheckResult] = Field(default_factory=list)
    itc_eligible: float = 0.0
    itc_at_risk: float = 0.0
    rcm_cash_liability: float = 0.0
    rcm_self_invoice_deadline: Optional[str] = None
    rcm_days_remaining: Optional[int] = None
    expected_valid_supplier_gstin: Optional[str] = None
    arithmetic_discrepancy: float = 0.0
    effective_eval_date: str = ""
    qr_verified: bool = False
    qr_metadata: dict[str, Any] = Field(default_factory=dict)
    policy_version_id: str = "v1.0"


class InvoiceAuditRecord(BaseModel):
    audit_id: str
    filename: str
    image_url: str
    preview_url: Optional[str] = None
    is_demo: bool = True
    model_used: str = ""
    tokens_used: int = 0
    latency_ms: int = 0
    policy_version_id: str = "v1.0"
    actor_role: str = "partner_ca"
    approver_name: str = "Partner CA"
    policy_sha256: str = ""
    record_sha256: str = ""
    extraction: InvoiceExtraction
    verification: VerificationReport
    created_at: str


class ReconciliationRow(BaseModel):
    bucket: Literal[
        "BUCKET_1_EXACT",
        "BUCKET_2_NORMALIZED",
        "BUCKET_3_MISSING_IN_2B",
        "BUCKET_4_COMPLIANCE",
        "RCM_EXCLUDED",
    ]
    supplier_gstin: str
    supplier_name: str
    doc_type: str
    pr_invoice_no: Optional[str] = None
    gstr2b_invoice_no: Optional[str] = None
    invoice_date: Optional[str] = None
    hsn_code: Optional[str] = None
    pr_taxable: float = 0.0
    pr_cgst: float = 0.0
    pr_sgst: float = 0.0
    pr_igst: float = 0.0
    pr_total_tax: float = 0.0
    g2b_taxable: float = 0.0
    g2b_cgst: float = 0.0
    g2b_sgst: float = 0.0
    g2b_igst: float = 0.0
    g2b_total_tax: float = 0.0
    tax_variance: float = 0.0
    itc_impact: float = 0.0
    flags: list[str] = Field(default_factory=list)
    note: str = ""
    days_unpaid: Optional[int] = None
    ims_status: Optional[str] = None
    ims_pending_periods: Optional[int] = None


class ReconciliationReport(BaseModel):
    run_id: str
    return_period: str = "112026"
    buyer_gstin: str = "27AAACC1206D1ZG"
    pr_row_count: int
    gstr2b_row_count: int
    bucket_counts: dict[str, int]
    total_pr_itc: float
    total_2b_itc: float
    itc_at_risk_bucket3: float
    blocked_itc_sec17_5: float
    rcm_table_4a3_tax: float
    drc01c_variance_amount: float
    drc01c_variance_pct: float
    drc01c_triggered: bool
    drc01c_reply_deadline_days: int = 7
    dataset_source: Literal["sample", "custom"] = "sample"
    pr_filename: str = "purchase_register.csv"
    gstr2b_filename: str = "gstr2b.json"
    policy_version_id: str = "v1.0"
    actor_role: str = "partner_ca"
    approver_name: str = "Partner CA"
    policy_sha256: str = ""
    record_sha256: str = ""
    rows: list[ReconciliationRow]
    created_at: str


class TraceEvent(BaseModel):
    event: str
    data: dict[str, Any]


class AgentResolution(BaseModel):
    resolution_id: str
    target_type: Literal["invoice", "reconciliation"]
    target_id: str
    artifact_type: Literal["auto", "drc01c_reply", "vendor_email", "rcm_checklist"]
    model_used: str
    thinking_summaries: list[str] = Field(default_factory=list)
    tool_trace: list[dict[str, Any]] = Field(default_factory=list)
    search_citations: list[dict[str, Any]] = Field(default_factory=list)
    markdown_output: str = ""
    tokens_used: int = 0
    dpdp_shield_enabled: bool = True
    pii_masked_count: int = 0
    pii_counts_by_type: dict[str, int] = Field(default_factory=dict)
    redacted_payload_preview: str = ""
    policy_version_id: str = "v1.0"
    created_at: str


# ---------------------------------------------------------------------------
# Tab 3: Typed 5-Lever HITL Regulatory Policy Gate Models
# ---------------------------------------------------------------------------


class HsnRateOverride(BaseModel):
    hsn_prefix: str = Field(description="Digits-only HSN or SAC prefix, e.g. '392690' or '820750'.")
    allowed_rates: list[float] = Field(description="Allowed GST rate percentages for this HSN prefix.")
    effective_from: str = Field(description="ISO start date YYYY-MM-DD.")
    effective_to: Optional[str] = Field(default=None, description="Optional ISO end date YYYY-MM-DD.")
    description: str = ""


class Drc01cThresholdParam(BaseModel):
    variance_pct: float = 20.0
    variance_amount: float = 2500000.0
    rounding_tolerance: float = 1.0


class PolicyParameters(BaseModel):
    gst2_cutoff_date: str = "2025-09-22"
    gst2_valid_slabs: list[float] = Field(default_factory=lambda: [0.0, 5.0, 18.0, 40.0])
    pre_gst2_valid_slabs: list[float] = Field(default_factory=lambda: [0.0, 5.0, 12.0, 18.0, 28.0])
    hsn_rate_overrides: list[HsnRateOverride] = Field(default_factory=list)
    rcm_gta_rate_pct: float = 5.0
    rcm_import_rate_pct: float = 18.0
    rcm_self_invoice_days: int = 30
    rule37_unpaid_days: int = 180
    drc01c: Drc01cThresholdParam = Field(default_factory=Drc01cThresholdParam)


class PolicyPatch(BaseModel):
    classification: Literal["EXECUTABLE_POLICY_DIFF", "ADVISORY_NEEDS_CODE_PR"] = "EXECUTABLE_POLICY_DIFF"
    title: str = ""
    notification_ref: str = ""
    effective_from: Optional[str] = None
    effective_to: Optional[str] = None
    summary: str = ""
    engineering_escalation_reason: Optional[str] = None
    gst2_valid_slabs: Optional[list[float]] = None
    hsn_rate_overrides_upsert: list[HsnRateOverride] = Field(default_factory=list)
    rcm_gta_rate_pct: Optional[float] = None
    rcm_import_rate_pct: Optional[float] = None
    rcm_self_invoice_days: Optional[int] = None
    rule37_unpaid_days: Optional[int] = None
    drc01c_variance_pct: Optional[float] = None
    drc01c_variance_amount: Optional[float] = None
    drc01c_rounding_tolerance: Optional[float] = None


class DecisionGateScore(BaseModel):
    model_used: str
    fits_parameter_schema: float
    fits_confidence: float
    has_explicit_effective_date: float
    date_confidence: float
    is_binding_notification: float
    binding_confidence: float
    gate_passed: bool
    block_reasons: list[str] = Field(default_factory=list)


class InvoiceBlastDiff(BaseModel):
    filename: str
    invoice_no: str
    supplier_name: str
    hsn_code: str
    before_decision: str
    after_decision: str
    flipped: bool
    before_itc_eligible: float
    after_itc_eligible: float
    itc_delta: float
    line_overcharge_delta: float = 0.0
    after_codes: list[str] = Field(default_factory=list)


class BlastRadiusReport(BaseModel):
    base_policy_version: str
    source_mode: Literal["audited_and_ground_truth", "audited_only"] = "audited_and_ground_truth"
    evaluation_provenance: Literal[
        "live_audited",
        "baseline_demo_fixture",
        "mixed_live_and_baseline",
    ] = "baseline_demo_fixture"
    evaluation_provenance_label: str = "Baseline demo fixture"
    live_audited_filenames: list[str] = Field(default_factory=list)
    baseline_fallback_filenames: list[str] = Field(default_factory=list)
    invoices_evaluated: int
    invoices_flipped: int
    net_itc_delta: float
    invoice_diffs: list[InvoiceBlastDiff] = Field(default_factory=list)
    recon_drc01c_before: bool = True
    recon_drc01c_after: bool = True
    recon_flag_changes: list[str] = Field(default_factory=list)


class PolicyProposal(BaseModel):
    proposal_id: str
    base_version_id: str
    source_type: Literal["fixture", "manual_paste", "live_search"]
    source_label: str = ""
    source_text: str
    source_url: Optional[str] = None
    source_verified: bool = False
    fetched_at: Optional[str] = None
    search_citations: list[dict[str, str]] = Field(default_factory=list)
    decision_gate: DecisionGateScore
    patch: PolicyPatch
    blast_radius: BlastRadiusReport
    status: Literal["PENDING", "APPROVED", "REJECTED", "BLOCKED_GUARDRAIL"]
    reviewer_name: Optional[str] = None
    reviewer_note: Optional[str] = None
    resulting_version_id: Optional[str] = None
    tokens_used: int = 0
    created_at: str


class PolicyVersion(BaseModel):
    version_id: str
    seq: int = 1
    parent_version_id: Optional[str] = None
    title: str
    notification_ref: str = ""
    summary: str = ""
    approved_by: str = "Statutory Seed"
    approver_name: str = "Statutory Seed"
    actor_role: str = "partner_ca"
    approval_note: str = ""
    source_proposal_id: Optional[str] = None
    is_active: bool = True
    prev_policy_sha256: str = "0" * 64
    record_sha256: str = ""
    parameters: PolicyParameters = Field(default_factory=PolicyParameters)
    created_at: str
