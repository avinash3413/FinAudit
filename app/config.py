"""Central configuration for FinAudit loaded from environment / .env."""

from __future__ import annotations

import os
from datetime import date
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent
load_dotenv(ROOT_DIR / ".env")

DEMO_DATA_DIR = ROOT_DIR / "demo_data"
DEMO_INVOICES_DIR = DEMO_DATA_DIR / "invoices"
DEMO_KEYS_DIR = DEMO_DATA_DIR / "keys"
PUBLIC_KEY_PATH = DEMO_KEYS_DIR / "irp_public_key.pem"
PR_CSV_PATH = DEMO_DATA_DIR / "purchase_register.csv"
GSTR2B_JSON_PATH = DEMO_DATA_DIR / "gstr2b.json"
GROUND_TRUTH_PATH = DEMO_DATA_DIR / "ground_truth.json"

UPLOAD_DIR = Path(os.getenv("FINAUDIT_UPLOAD_DIR", "/tmp/finaudit_uploads"))
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = os.getenv("FINAUDIT_DB_PATH", str(ROOT_DIR / "finaudit.db"))


def _parse_bool_env(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


SESSION_ISOLATION_ENABLED = _parse_bool_env("FINAUDIT_SESSION_ISOLATION", False)
DEMO_MODE_ENABLED = _parse_bool_env("FINAUDIT_DEMO_MODE", False)
SESSION_DB_DIR = Path(os.getenv("FINAUDIT_SESSION_DIR", str(ROOT_DIR / "data" / "sessions")))
SESSION_TTL_SECONDS = int(os.getenv("FINAUDIT_SESSION_TTL_SECONDS", str(6 * 3600)))


def is_session_isolation_enabled() -> bool:
    return _parse_bool_env("FINAUDIT_SESSION_ISOLATION", SESSION_ISOLATION_ENABLED)


def is_demo_mode_enabled() -> bool:
    return _parse_bool_env("FINAUDIT_DEMO_MODE", DEMO_MODE_ENABLED)

# Gemini 4 model configuration (override via env vars without code changes)
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GEMINI_EXTRACTION_MODEL = os.getenv("GEMINI_EXTRACTION_MODEL", "gemini-helium").strip()
GEMINI_EXTRACTION_THINKING_LEVEL = os.getenv("GEMINI_EXTRACTION_THINKING_LEVEL", "minimal").strip()
GEMINI_AGENT_MODEL = os.getenv("GEMINI_AGENT_MODEL", "gemini-4-neon").strip()
GEMINI_AGENT_THINKING_LEVEL = os.getenv("GEMINI_AGENT_THINKING_LEVEL", "low").strip()
GEMINI_DECISION_MODEL = os.getenv("GEMINI_DECISION_MODEL", "gemini-decision-2").strip()

# Statutory reference dates
GST2_CUTOFF_DATE = date(2025, 9, 22)
GST2_VALID_SLABS = {0.0, 5.0, 18.0, 40.0}
PRE_GST2_VALID_SLABS = {0.0, 5.0, 12.0, 18.0, 28.0}

_eval_date_raw = os.getenv("FINAUDIT_EVAL_DATE", "2026-12-18").strip()
try:
    DEFAULT_EVAL_DATE = date.fromisoformat(_eval_date_raw)
except ValueError:
    DEFAULT_EVAL_DATE = date(2026, 12, 18)

_cbic_domains_raw = os.getenv("FINAUDIT_CBIC_ALLOWED_DOMAINS", "").strip()
if _cbic_domains_raw:
    CBIC_ALLOWED_DOMAINS: tuple[str, ...] = tuple(
        d.strip().lower().lstrip(".").rstrip(".")
        for d in _cbic_domains_raw.split(",")
        if d.strip().lstrip(".").rstrip(".")
    )
else:
    CBIC_ALLOWED_DOMAINS = ("cbic.gov.in", "cbic-gst.gov.in")


def is_allowed_source(url: str, allowed_domains: Optional[tuple[str, ...]] = None) -> bool:
    """Return True only when url is http(s) and hostname matches or is a strict subdomain of an allowed domain."""
    raw = (url or "").strip()
    if not raw:
        return False
    parsed = urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False
    domains = allowed_domains if allowed_domains is not None else CBIC_ALLOWED_DOMAINS
    for d in domains:
        norm = (d or "").strip().lower().lstrip(".").rstrip(".")
        if not norm:
            continue
        if host == norm or host.endswith("." + norm):
            return True
    return False


GOOGLE_GROUNDING_REDIRECT_HOSTS: tuple[str, ...] = ("vertexaisearch.cloud.google.com",)


def is_google_grounding_redirect(url: str) -> bool:
    """Return True only for HTTPS Google grounding redirect URLs with no userinfo and default port."""
    raw = (url or "").strip()
    if not raw:
        return False
    try:
        parsed = urlparse(raw)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme.lower() != "https":
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if port not in (None, 443):
        return False
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    return host in GOOGLE_GROUNDING_REDIRECT_HOSTS

# Curated catalog metadata for the 6 demo invoices
DEMO_INVOICE_CATALOG = [
    {
        "filename": "01_einvoice_valid_qr.png",
        "short_label": "01 · Signed e-Invoice QR",
        "subtitle": "Vanguard Compute · ₹2,36,000 · Tier 0 Crypto",
        "tag": "TIER 0 QR",
    },
    {
        "filename": "02_messy_scan_valid.png",
        "short_label": "02 · Camera Scan Invoice",
        "subtitle": "MechTech Tooling · ₹1,77,000 · Skewed scan",
        "tag": "OCR PASS",
    },
    {
        "filename": "03_gst2_legacy_12pct.png",
        "short_label": "03 · Legacy 12% GST Slab",
        "subtitle": "PolyCraft Mouldings · ₹1,12,000 · Post-reform rate",
        "tag": "GST 2.0",
    },
    {
        "filename": "04_bad_gstin_and_math.png",
        "short_label": "04 · GSTIN & ₹150 Math Variance",
        "subtitle": "Unitech Hydraulics · ₹82,750 · Checksum & total",
        "tag": "TIER 3 REVIEW",
    },
    {
        "filename": "05_rcm_domestic_gta.png",
        "short_label": "05 · Domestic GTA (RCM)",
        "subtitle": "Shree Ganesh Roadways · ₹48,000 · 5% Rule 47A",
        "tag": "RCM DOM",
    },
    {
        "filename": "06_rcm_foreign_saas.png",
        "short_label": "06 · Foreign SaaS (RCM)",
        "subtitle": "CloudVector Inc. USA · ₹86,000 · 18% IGST",
        "tag": "RCM IMP",
    },
]

# Curated synthetic demo notification fixtures for Tab 3 (HITL Regulatory Policy Gate)
POLICY_FIXTURES = [
    {
        "fixture_id": "fixture_unlock_392690",
        "label": "HSN 392690 Transitional 12% Slab (+₹12,000 ITC)",
        "badge": "+₹12k ITC",
        "tone": "emerald",
        "synthetic": True,
        "source_label": "Synthetic Demo Notification DEMO-01/2026-CT(Rate)",
        "text": (
            "Synthetic Demo Notification DEMO-01/2026-CT(Rate), dated 25-09-2025: "
            "In exercise of powers conferred by Section 11(1) of the CGST Act, 2017, on recommendation "
            "of the GST Council, registered manufacturers clearing moulded polymer industrial housings "
            "and cable gland enclosures falling under HSN 392690 are permitted to levy the transitional "
            "12% GST slab (6% CGST + 6% SGST or 12% IGST) alongside 18% from effective date 2025-09-22 "
            "up to 2026-12-31."
        ),
    },
    {
        "fixture_id": "fixture_tighten_820750",
        "label": "HSN 820750 Rate Cut 18% → 5% (-₹27,000 ITC)",
        "badge": "-₹27k ITC",
        "tone": "rose",
        "synthetic": True,
        "source_label": "Synthetic Demo Notification DEMO-02/2026-CT(Rate)",
        "text": (
            "Synthetic Demo Notification DEMO-02/2026-CT(Rate), dated 15-11-2026: "
            "In exercise of powers under Section 9(1) of the CGST Act, 2017, the Central Government "
            "hereby rationalizes the GST rate on interchangeable carbide solid end mills and industrial "
            "drilling/milling tools under HSN 820750 from 18% to a concessional 5% slab (2.5% CGST + "
            "2.5% SGST), effective from 2026-11-15. Invoices charging 18% on HSN 820750 on or after "
            "2026-11-15 are non-compliant excess tax collections."
        ),
    },
    {
        "fixture_id": "fixture_guardrail_block",
        "label": "MoF Consultation Draft (Undated · Non-Binding)",
        "badge": "NON-BINDING",
        "tone": "amber",
        "synthetic": True,
        "source_label": "Synthetic Demo Draft DEMO-03 (Undated · Non-Binding)",
        "text": (
            "Synthetic Demo Consultation Draft DEMO-03 (Undated · Non-Binding): "
            "An inter-ministerial working group is exploring a new multi-factor inverted-duty export "
            "working-capital refund formula weighted by quarterly domestic steel-scrap price indices "
            "and state industrial power tariffs; exact statutory formula and effective date will be "
            "notified following stakeholder consultations."
        ),
    },
]
