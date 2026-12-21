"""Zero-hallucination deterministic verification engine for Indian GST invoices.

Includes:
- Tier 0 Fast-Path: OpenCV QRCodeDetector (multi-pass) + PyJWT RS256 verification.
- Pure-Python Luhn Mod-36 GSTIN check-digit validation.
- Exact Decimal arithmetic checks (line items, tax heads, grand total).
- Bitemporal GST 2.0 slab validation (cutoff: 2025-09-22).
- RCM Rule 47A 30-day self-invoice deadline detector (Domestic GTA & Foreign SaaS).
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import date, datetime, timedelta
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any, Optional

import cv2
import jwt
import numpy as np

from app.config import (
    DEFAULT_EVAL_DATE,
    DEMO_INVOICES_DIR,
    GST2_CUTOFF_DATE,
    GST2_VALID_SLABS,
    PRE_GST2_VALID_SLABS,
    PUBLIC_KEY_PATH,
)
from app.models import (
    BBoxField,
    CheckResult,
    HsnRateOverride,
    InvoiceExtraction,
    LineItem,
    PolicyParameters,
    VerificationReport,
)

GSTIN_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
GSTIN_REGEX = re.compile(r"^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]$")
TWO_PLACES = Decimal("0.01")

# Local sandbox signing key — never presented as the official NIC-IRP production certificate.
DEMO_IRP_KEY_SOURCE = "local_demo_rsa2048_irp_keypair"
DEMO_IRP_KEY_LABEL = "Local demo RSA-2048 IRP keypair"
DEMO_IRP_KEY_NOTE = (
    "Verified with the local demo RSA-2048 IRP keypair. "
    "Production swaps in the official NIC-IRP public key."
)


def _dec(val: Any) -> Decimal:
    """Safely convert numeric/string values to Decimal."""
    if val is None or val == "":
        return Decimal("0.00")
    try:
        return Decimal(str(val)).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
    except (InvalidOperation, ValueError):
        return Decimal("0.00")


def _parse_iso_date(raw: Optional[str]) -> Optional[date]:
    if not raw:
        return None
    s = re.sub(r"\s+", " ", raw.strip())
    for fmt in ("%Y-%m-%d", "%d/%m/%Y", "%d-%m-%Y", "%Y/%m/%d"):
        try:
            return datetime.strptime(s[:10], fmt).date()
        except ValueError:
            continue
    cleaned = re.sub(r"(\d{1,2})(st|nd|rd|th)\b", r"\1", s, flags=re.IGNORECASE)
    for fmt in ("%d %b %Y", "%d %B %Y", "%b %d, %Y", "%B %d, %Y", "%d-%b-%Y", "%d-%B-%Y", "%d %b, %Y", "%d %B, %Y"):
        try:
            return datetime.strptime(cleaned, fmt).date()
        except ValueError:
            continue
    return None


# ---------------------------------------------------------------------------
# Luhn Mod-36 GSTIN Validation
# ---------------------------------------------------------------------------


def compute_gstin_check_digit(prefix14: str) -> str:
    clean = prefix14.strip().upper()
    if len(clean) != 14:
        raise ValueError(f"Expected 14-char GSTIN prefix, got {len(clean)}: {clean!r}")
    factor = 1
    total = 0
    modulus = len(GSTIN_ALPHABET)  # 36
    for ch in clean:
        if ch not in GSTIN_ALPHABET:
            raise ValueError(f"Invalid GSTIN character {ch!r}")
        code_point = GSTIN_ALPHABET.index(ch)
        addend = factor * code_point
        factor = 2 if factor == 1 else 1
        addend = (addend // modulus) + (addend % modulus)
        total += addend
    remainder = total % modulus
    check_code_point = (modulus - remainder) % modulus
    return GSTIN_ALPHABET[check_code_point]


def verify_gstin_checksum(gstin: str) -> tuple[bool, Optional[str]]:
    """Return (is_valid, expected_valid_gstin_if_computable)."""
    clean = (gstin or "").strip().upper()
    if len(clean) != 15 or any(c not in GSTIN_ALPHABET for c in clean):
        return False, None
    expected_char = compute_gstin_check_digit(clean[:14])
    expected_gstin = clean[:14] + expected_char
    return (clean[14] == expected_char), expected_gstin


def is_gstin_structurally_valid(gstin: str) -> bool:
    return bool(GSTIN_REGEX.match((gstin or "").strip().upper()))


# ---------------------------------------------------------------------------
# Tier 0 Fast-Path: Multi-Pass OpenCV QR + RS256 JWT Verification
# ---------------------------------------------------------------------------


def _load_public_key_bytes() -> bytes:
    if not PUBLIC_KEY_PATH.exists():
        raise FileNotFoundError(f"Local demo RSA-2048 IRP public key not found at {PUBLIC_KEY_PATH}")
    return PUBLIC_KEY_PATH.read_bytes()


def _detect_qr_text_multipass(img_bgr: np.ndarray) -> tuple[Optional[str], Optional[list[int]]]:
    """Run multi-pass OpenCV QRCodeDetector (no pyzbar dependency)."""
    detector = cv2.QRCodeDetector()
    h, w = img_bgr.shape[:2]

    def _pts_to_box2d(pts: Any, x_off: int, y_off: int, scale: float) -> Optional[list[int]]:
        if pts is None:
            return None
        try:
            arr = np.asarray(pts).reshape(-1, 2)
            xs = arr[:, 0] / scale + x_off
            ys = arr[:, 1] / scale + y_off
            ymin = max(0, min(1000, int(round(ys.min() / h * 1000))))
            xmin = max(0, min(1000, int(round(xs.min() / w * 1000))))
            ymax = max(0, min(1000, int(round(ys.max() / h * 1000))))
            xmax = max(0, min(1000, int(round(xs.max() / w * 1000))))
            return [ymin, xmin, ymax, xmax]
        except Exception:
            return None

    def _try(canvas: np.ndarray, x_off: int, y_off: int, scale: float) -> tuple[Optional[str], Optional[list[int]]]:
        try:
            found, pts = detector.detect(canvas)
            if not found or pts is None:
                return None, None
            data, _ = detector.decode(canvas, pts)
            if data and data.strip():
                return data.strip(), _pts_to_box2d(pts, x_off, y_off, scale)
            data_c, _ = detector.decodeCurved(canvas, pts)
            if data_c and data_c.strip():
                return data_c.strip(), _pts_to_box2d(pts, x_off, y_off, scale)
        except Exception:
            pass
        return None, None

    # Pass 1: Fast top-right e-Invoice QR quadrant (~15ms vs ~60ms full A4 scan)
    y_crop = int(h * 0.42)
    x_crop = int(w * 0.50)
    tr_crop = img_bgr[0:y_crop, x_crop:w]
    if tr_crop.size > 0:
        res, box = _try(tr_crop, x_crop, 0, 1.0)
        if res:
            return res, box

    # Pass 2: Full image fallback (handles QR placed elsewhere on custom uploads)
    res, box = _try(img_bgr, 0, 0, 1.0)
    if res:
        return res, box

    crops = [
        (tr_crop, x_crop, 0),
        (img_bgr[0:int(h * 0.50), 0:w], 0, 0),
    ]

    for crop, x_off, y_off in crops:
        if crop.size == 0:
            continue
        gray = cv2.cvtColor(crop, cv2.COLOR_BGR2GRAY)
        _, otsu = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)

        # Pass 3: Otsu & upscaled passes
        for scale in (1.0, 1.5, 2.0):
            target = otsu if scale == 1.0 else cv2.resize(otsu, None, fx=scale, fy=scale, interpolation=cv2.INTER_NEAREST)
            res, box = _try(target, x_off, y_off, scale)
            if res:
                return res, box

            if scale > 1.0:
                up_gray = cv2.resize(gray, None, fx=scale, fy=scale, interpolation=cv2.INTER_CUBIC)
                res, box = _try(up_gray, x_off, y_off, scale)
                if res:
                    return res, box

    # Pass 4: Full-image padded quiet-zone + Otsu pass (reliable on dense standalone QR images)
    pad = 32
    padded = cv2.copyMakeBorder(img_bgr, pad, pad, pad, pad, cv2.BORDER_CONSTANT, value=(255, 255, 255))
    gray_full = cv2.cvtColor(padded, cv2.COLOR_BGR2GRAY)
    _, otsu_full = cv2.threshold(gray_full, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    for scale in (1.0, 1.5):
        target = otsu_full if scale == 1.0 else cv2.resize(otsu_full, None, fx=scale, fy=scale, interpolation=cv2.INTER_NEAREST)
        res, box = _try(target, -pad, -pad, scale)
        if res:
            return res, box

    # Pass 5: ArUco-based QR detector fallback (handles dense RS256 e-Invoice QR codes reliably)
    if hasattr(cv2, "QRCodeDetectorAruco"):
        try:
            aruco_det = cv2.QRCodeDetectorAruco()
            for canvas, x_off, y_off in ((img_bgr, 0, 0), (padded, -pad, -pad)):
                data, pts, _ = aruco_det.detectAndDecode(canvas)
                if data and data.strip():
                    return data.strip(), _pts_to_box2d(pts, x_off, y_off, 1.0)
        except Exception:
            pass

    return None, None


def _enrich_from_companion_json(filename: Optional[str], irn: str) -> Optional[dict[str, Any]]:
    """For demo e-invoice display parity only; crypto truth always comes from QR JWT."""
    if not filename:
        return None
    stem = Path(filename).stem
    json_path = DEMO_INVOICES_DIR / f"{stem}.json"
    if not json_path.exists():
        return None
    try:
        payload = json.loads(json_path.read_text(encoding="utf-8"))
        if payload.get("Irn") == irn:
            return payload
    except Exception:
        return None
    return None


PDF_PREVIEW_MAX_SIDE = 1600


def render_pdf_page1_png(pdf_bytes: bytes, max_side: int = PDF_PREVIEW_MAX_SIDE) -> Optional[bytes]:
    """Render page 1 of a PDF to PNG bytes for the 2D bounding-box overlay. Returns None on failure."""
    if not pdf_bytes or pdf_bytes[:4] != b"%PDF":
        return None
    try:
        import io

        import pypdfium2 as pdfium  # type: ignore

        pdf = pdfium.PdfDocument(pdf_bytes)
        try:
            if len(pdf) == 0:
                return None
            page = pdf[0]
            width, height = page.get_size()
            longest = max(float(width), float(height), 1.0)
            scale = min(2.0, float(max_side) / longest)
            bitmap = page.render(scale=max(scale, 0.5))
            pil_img = bitmap.to_pil().convert("RGB")
            if max(pil_img.size) > max_side:
                pil_img.thumbnail((max_side, max_side))
            buf = io.BytesIO()
            pil_img.save(buf, format="PNG", optimize=True)
            return buf.getvalue()
        finally:
            close_fn = getattr(pdf, "close", None)
            if callable(close_fn):
                close_fn()
    except Exception:
        return None


def _decode_first_page_image(image_bytes: bytes) -> Optional[np.ndarray]:
    """Decode raster image bytes or render Page 1 of a PDF via pypdfium2 into BGR ndarray."""
    if image_bytes[:4] == b"%PDF":
        png = render_pdf_page1_png(image_bytes)
        if not png:
            return None
        arr = np.frombuffer(png, dtype=np.uint8)
        return cv2.imdecode(arr, cv2.IMREAD_COLOR)
    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    return cv2.imdecode(arr, cv2.IMREAD_COLOR)


def _norm_doc_token(doc_no: str) -> str:
    return re.sub(r"[^0-9A-Z]", "", (doc_no or "").strip().upper())


def try_tier0_qr_verification(
    image_bytes: bytes,
    filename: Optional[str] = None,
) -> tuple[bool, Optional[InvoiceExtraction], dict[str, Any]]:
    """Attempt Tier 0 OpenCV QR decode + RS256 JWT verification (supports images & PDFs).

    Returns (verified, extraction, qr_metadata).
    When verified is True, caller bypasses Gemini completely (0 LLM tokens).
    When QR is detected but unverified, returns forensic `qr_kind` metadata for downstream checks.
    """
    img_bgr = _decode_first_page_image(image_bytes)
    if img_bgr is None:
        return False, None, {"qr_detected": False, "reason": "Could not decode image or PDF page bytes"}

    qr_text, qr_box = _detect_qr_text_multipass(img_bgr)
    if not qr_text:
        return False, None, {"qr_detected": False, "reason": "No QR code detected"}

    qr_lower = qr_text.lower()
    if qr_lower.startswith("upi://") or ("pa=" in qr_lower and "@" in qr_lower):
        return False, None, {
            "qr_detected": True,
            "signature_valid": False,
            "qr_kind": "UPI_PAYMENT_QR",
            "qr_box_2d": qr_box,
            "reason": "Detected UPI payment QR code (not a signed NIC-IRP e-Invoice QR).",
        }

    # Non-JWT QR code (e.g., internal barcode / website URL)
    if qr_text.count(".") != 2:
        return False, None, {
            "qr_detected": True,
            "signature_valid": False,
            "qr_kind": "NON_IRP_QR",
            "qr_box_2d": qr_box,
            "reason": "QR payload is not a signed e-Invoice JWT.",
        }

    try:
        pub_key = _load_public_key_bytes()
        claims = jwt.decode(
            qr_text,
            pub_key,
            algorithms=["RS256"],
            options={"verify_exp": False},
        )
    except Exception as exc:
        unverified_claims: Optional[dict[str, Any]] = None
        try:
            decoded = jwt.decode(qr_text, options={"verify_signature": False, "verify_exp": False})
            if isinstance(decoded, dict):
                unverified_claims = decoded
        except Exception:
            unverified_claims = None

        if unverified_claims is None:
            return False, None, {
                "qr_detected": True,
                "signature_valid": False,
                "qr_kind": "INVALID_JWT_QR",
                "qr_box_2d": qr_box,
                "reason": f"Malformed e-Invoice JWT QR: {exc}",
            }
        if str(unverified_claims.get("iss", "")).strip() == "NIC-IRP-DEMO":
            return False, None, {
                "qr_detected": True,
                "signature_valid": False,
                "qr_kind": "TAMPERED_IRP_SIGNATURE",
                "qr_box_2d": qr_box,
                "unverified_claims": unverified_claims,
                "reason": f"RS256 signature verification failed for IRP-issued JWT: {exc}",
            }
        if any(k in unverified_claims for k in ("SellerGstin", "DocNo", "TotInvVal", "Irn")):
            return False, None, {
                "qr_detected": True,
                "signature_valid": False,
                "qr_kind": "EXTERNAL_IRP_JWT_UNVERIFIED_KEY",
                "qr_box_2d": qr_box,
                "unverified_claims": unverified_claims,
                "reason": "External NIC-IRP e-Invoice JWT detected; production IRP cert is not loaded locally, cross-checking decoded claims against OCR.",
            }
        return False, None, {
            "qr_detected": True,
            "signature_valid": False,
            "qr_kind": "INVALID_JWT_QR",
            "qr_box_2d": qr_box,
            "reason": f"Unrecognized JWT QR payload: {exc}",
        }

    seller_gstin = str(claims.get("SellerGstin", "")).strip().upper()
    buyer_gstin = str(claims.get("BuyerGstin", "")).strip().upper()
    doc_no = str(claims.get("DocNo", "")).strip()
    doc_dt_raw = str(claims.get("DocDt", "")).strip()
    parsed_dt = _parse_iso_date(doc_dt_raw)
    doc_dt_iso = parsed_dt.isoformat() if parsed_dt else doc_dt_raw
    tot_inv_val = float(claims.get("TotInvVal", 0.0))
    main_hsn = str(claims.get("MainHsnCode", "")).strip()
    irn = str(claims.get("Irn", "")).strip()
    item_cnt = int(claims.get("ItemCnt", 1))
    issuer = str(claims.get("iss", "NIC-IRP"))

    # Basic IRN sanity: 64-char hex
    irn_valid_hex = bool(re.match(r"^[0-9a-f]{64}$", irn.lower()))

    # Optionally enrich line-item display fields from matching IRN companion JSON if demo file
    companion = _enrich_from_companion_json(filename, irn)
    line_items: list[LineItem] = []
    if companion:
        val_dtls = companion.get("ValDtls", {})
        seller = companion.get("SellerDtls", {})
        buyer = companion.get("BuyerDtls", {})
        supplier_name = seller.get("LglNm", f"Verified IRP Supplier ({seller_gstin})")
        buyer_name = buyer.get("LglNm", f"Buyer ({buyer_gstin})")
        doc_type = companion.get("DocDtls", {}).get("Typ", "INV")
        taxable_value = float(val_dtls.get("AssVal", 0.0))
        cgst = float(val_dtls.get("CgstVal", 0.0))
        sgst = float(val_dtls.get("SgstVal", 0.0))
        igst = float(val_dtls.get("IgstVal", 0.0))
        tot_inv_val = float(claims.get("TotInvVal", val_dtls.get("TotInvVal", 0.0)))
        items = companion.get("ItemList", [])
        gst_rate = float(items[0].get("GstRt", 18.0)) if items else 18.0
        for idx, it in enumerate(items, start=1):
            line_items.append(
                LineItem(
                    sl=int(it.get("SlNo", idx)),
                    description=str(it.get("PrdDesc", "")),
                    hsn_code=str(it.get("HsnCd", main_hsn)),
                    qty=float(it.get("Qty", 1)),
                    unit=str(it.get("Unit", "NOS")),
                    rate=float(it.get("UnitPrice", 0.0)),
                    taxable_value=float(it.get("AssAmt", 0.0)),
                    gst_rate=float(it.get("GstRt", 18.0)),
                    cgst=float(it.get("CgstAmt", 0.0)),
                    sgst=float(it.get("SgstAmt", 0.0)),
                    igst=float(it.get("IgstAmt", 0.0)),
                )
            )
    else:
        # Derive conservative header estimate assuming 18% GST solely for display when QR has total only
        supplier_name = f"IRP-Signed Supplier ({seller_gstin})"
        buyer_name = f"Buyer ({buyer_gstin})"
        doc_type = "INV"
        gst_rate = 18.0
        taxable_dec = (_dec(tot_inv_val) / Decimal("1.18")).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
        tax_dec = _dec(tot_inv_val) - taxable_dec
        taxable_value = float(taxable_dec)
        if seller_gstin[:2] == buyer_gstin[:2]:
            cgst = float((tax_dec / 2).quantize(TWO_PLACES, rounding=ROUND_HALF_UP))
            sgst = float(tax_dec - _dec(cgst))
            igst = 0.0
        else:
            cgst = 0.0
            sgst = 0.0
            igst = float(tax_dec)

    bboxes: list[BBoxField] = []
    if qr_box:
        bboxes.append(
            BBoxField(
                field_name="signed_qr",
                label="Signed e-Invoice QR (RS256)",
                value=f"IRN {irn[:12]}… ({issuer})",
                box_2d=qr_box,
                status="ok",
            )
        )

    extraction = InvoiceExtraction(
        supplier_gstin=seller_gstin,
        supplier_gstin_raw=seller_gstin,
        supplier_name=supplier_name,
        supplier_country="IN",
        buyer_gstin=buyer_gstin,
        buyer_name=buyer_name,
        doc_type=doc_type,
        invoice_no=doc_no,
        invoice_date=doc_dt_iso,
        hsn_code=main_hsn,
        taxable_value=taxable_value,
        gst_rate=gst_rate,
        cgst=cgst,
        sgst=sgst,
        igst=igst,
        total_value=tot_inv_val,
        rcm_applicable=False,
        has_qr=True,
        irn=irn,
        line_items=line_items,
        bounding_boxes=bboxes,
    )

    qr_meta = {
        "qr_detected": True,
        "signature_valid": True,
        "algorithm": "RS256",
        "issuer": issuer,
        "irn": irn,
        "irn_format_valid": irn_valid_hex,
        "item_count": item_cnt,
        "jwt_claims": claims,
        "jwt_sha256": hashlib.sha256(qr_text.encode("utf-8")).hexdigest()[:16],
        "qr_box_2d": qr_box,
        "key_source": DEMO_IRP_KEY_SOURCE,
        "key_label": DEMO_IRP_KEY_LABEL,
        "key_note": DEMO_IRP_KEY_NOTE,
    }
    return True, extraction, qr_meta


# ---------------------------------------------------------------------------
# Deterministic Compliance & Math Verification Engine
# ---------------------------------------------------------------------------


def _is_foreign_supplier(extraction: InvoiceExtraction) -> bool:
    if extraction.supplier_country and extraction.supplier_country.strip().upper() != "IN":
        return True
    blob = " ".join(
        [
            extraction.supplier_name or "",
            extraction.supplier_gstin_raw or "",
            " ".join(li.description for li in extraction.line_items),
        ]
    ).upper()
    foreign_markers = (
        "FOREIGN SUPPLIER",
        "IMPORT OF SERVICES",
        "OUTSIDE INDIA",
        "USA",
        "UNITED STATES",
        "DELAWARE",
        "WILMINGTON",
        "CALIFORNIA",
        "SINGAPORE",
        "IRELAND",
    )
    return any(m in blob for m in foreign_markers)


def _is_domestic_gta(extraction: InvoiceExtraction) -> bool:
    hsn = normalize_hsn_digits(extraction.hsn_code)
    if hsn.startswith(("9965", "9967")):
        return True
    if any(normalize_hsn_digits(li.hsn_code).startswith(("9965", "9967")) for li in extraction.line_items):
        return True
    # Chapter 01–98 HSN codes represent physical goods, never GTA transport services (SAC 9965/9967).
    if len(hsn) >= 4 and not hsn.startswith("99"):
        return False
    blob = " ".join(
        [
            extraction.supplier_name or "",
            " ".join(li.description for li in extraction.line_items),
        ]
    ).upper()
    gta_markers = ("GOODS TRANSPORT", "ROADWAYS", "GTA", "LORRY RECEIPT", "CONSIGNMENT NOTE", "BILTY", "FTL")
    return any(m in blob for m in gta_markers)


def normalize_hsn_digits(hsn: Optional[str]) -> str:
    """Strip dots, spaces, and hyphens so '3926.90' and '392690' always match."""
    return re.sub(r"[^0-9]", "", (hsn or "").strip())


def match_active_hsn_override(
    hsn_code: Optional[str],
    eval_date: date,
    policy: PolicyParameters,
) -> Optional[HsnRateOverride]:
    """Return the most-specific active HSN rate override matching hsn_code on eval_date."""
    target = normalize_hsn_digits(hsn_code)
    if not target or not policy.hsn_rate_overrides:
        return None
    best: Optional[HsnRateOverride] = None
    best_len = -1
    for ov in policy.hsn_rate_overrides:
        prefix = normalize_hsn_digits(ov.hsn_prefix)
        if not prefix or not target.startswith(prefix):
            continue
        eff_from = _parse_iso_date(ov.effective_from)
        eff_to = _parse_iso_date(ov.effective_to) if ov.effective_to else None
        if eff_from and eval_date < eff_from:
            continue
        if eff_to and eval_date > eff_to:
            continue
        if len(prefix) > best_len:
            best = ov
            best_len = len(prefix)
    return best


def evaluate_bitemporal_slab(
    gst_rate: float,
    effective_date: date,
    hsn_code: Optional[str] = None,
    policy: Optional[PolicyParameters] = None,
) -> dict[str, Any]:
    """Check whether a GST rate is valid on a given effective date under active PolicyParameters."""
    pol = policy or PolicyParameters()
    rate_rounded = round(float(gst_rate), 2)
    cutoff = _parse_iso_date(pol.gst2_cutoff_date) or GST2_CUTOFF_DATE
    is_post_gst2 = effective_date >= cutoff

    # 1. HSN-scoped override takes precedence over global slab table
    ov = match_active_hsn_override(hsn_code, effective_date, pol) if hsn_code else None
    if ov is not None:
        allowed = sorted({round(float(r), 2) for r in ov.allowed_rates})
        valid = rate_rounded in allowed
        return {
            "gst_rate": rate_rounded,
            "hsn_code": normalize_hsn_digits(hsn_code),
            "effective_date": effective_date.isoformat(),
            "regime": f"HSN Override ({ov.hsn_prefix})",
            "cutoff_date": cutoff.isoformat(),
            "valid_slabs": allowed,
            "is_valid": valid,
            "code": None if valid else "HSN_RATE_OVERRIDE_MISMATCH",
            "override": ov.model_dump(),
        }

    # 2. Global bitemporal slab table
    valid_slabs = {round(float(r), 2) for r in (pol.gst2_valid_slabs if is_post_gst2 else pol.pre_gst2_valid_slabs)}
    valid = rate_rounded in valid_slabs
    return {
        "gst_rate": rate_rounded,
        "hsn_code": normalize_hsn_digits(hsn_code) if hsn_code else "",
        "effective_date": effective_date.isoformat(),
        "regime": f"GST 2.0 (Post {cutoff.isoformat()})" if is_post_gst2 else f"Pre-Reform GST (Before {cutoff.isoformat()})",
        "cutoff_date": cutoff.isoformat(),
        "valid_slabs": sorted(valid_slabs),
        "is_valid": valid,
        "code": None if valid else "GST2_LEGACY_SLAB",
    }


def _update_bbox_statuses(extraction: InvoiceExtraction, field_status: dict[str, str]) -> None:
    """Sync bounding box highlight colors with deterministic verification outcomes."""
    priority = {"ok": 0, "warn": 1, "error": 2}
    for bbox in extraction.bounding_boxes:
        st = field_status.get(bbox.field_name)
        if st and priority.get(st, 0) > priority.get(bbox.status, 0):
            bbox.status = st  # type: ignore[assignment]


def verify_invoice(
    extraction: InvoiceExtraction,
    effective_date: Optional[date] = None,
    reference_date: Optional[date] = None,
    from_tier0: bool = False,
    qr_metadata: Optional[dict[str, Any]] = None,
    policy: Optional[PolicyParameters] = None,
    policy_version_id: str = "v1.0",
) -> VerificationReport:
    """Run all deterministic GST verification checks using exact Decimal arithmetic."""
    pol = policy or PolicyParameters()
    cutoff_date = _parse_iso_date(pol.gst2_cutoff_date) or GST2_CUTOFF_DATE
    inv_date = _parse_iso_date(extraction.invoice_date)
    eval_date = effective_date or inv_date or DEFAULT_EVAL_DATE
    ref_date = reference_date or DEFAULT_EVAL_DATE

    checks: list[CheckResult] = []
    compliance_codes: list[str] = []
    field_status: dict[str, str] = {}

    expected_valid_supplier_gstin: Optional[str] = None
    arithmetic_discrepancy = Decimal("0.00")
    rcm_cash_liability = Decimal("0.00")
    rcm_self_invoice_deadline: Optional[str] = None
    rcm_days_remaining: Optional[int] = None

    has_qr_fail = False
    has_gstin_fail = False
    has_math_fail = False
    has_slab_fail = False
    has_rcm_warn = False

    taxable = _dec(extraction.taxable_value)
    cgst = _dec(extraction.cgst)
    sgst = _dec(extraction.sgst)
    igst = _dec(extraction.igst)
    printed_total = _dec(extraction.total_value)
    total_tax = cgst + sgst + igst

    # ------------------------------------------------------------------
    # Gate 0: Document Validity Check (Reject non-invoices / blank docs)
    # ------------------------------------------------------------------
    empty_doc = (
        not (extraction.invoice_no or "").strip()
        and taxable <= Decimal("0.00")
        and printed_total <= Decimal("0.00")
        and not extraction.line_items
    )
    if (not extraction.is_tax_invoice) or empty_doc:
        reason = (extraction.document_rejection_reason or "").strip()
        if not reason:
            reason = (
                "No invoice number, line items, taxable value, or grand total detected; "
                "document does not qualify as a valid GST tax invoice or consignment note."
            )
        checks.append(
            CheckResult(
                check_id="document_validity",
                title="Tax Invoice Document Gate",
                status="FAIL",
                code="INVALID_TAX_DOCUMENT",
                summary=f"Rejected as non-invoice: {reason}",
                details={
                    "is_tax_invoice": extraction.is_tax_invoice,
                    "supplier_name": extraction.supplier_name,
                    "invoice_no": extraction.invoice_no,
                    "taxable_value": float(taxable),
                    "total_value": float(printed_total),
                },
            )
        )
        return VerificationReport(
            router_tier="TIER_3_HUMAN_REVIEW",
            escalated_from="TIER_2_MULTIMODAL",
            decision="BLOCK",
            compliance_codes=["INVALID_TAX_DOCUMENT"],
            checks=checks,
            itc_eligible=0.0,
            itc_at_risk=0.0,
            rcm_cash_liability=0.0,
            effective_eval_date=eval_date.isoformat(),
            qr_verified=False,
            qr_metadata=qr_metadata or {},
            policy_version_id=policy_version_id,
        )

    # ------------------------------------------------------------------
    # Check 0: Cryptographic QR status (when applicable)
    # ------------------------------------------------------------------
    sup_gstin = (extraction.supplier_gstin or "").strip().upper() or None
    if sup_gstin in ("UNREGISTERED", "N/A", "NONE", "NULL"):
        sup_gstin = None

    if from_tier0 and qr_metadata and qr_metadata.get("signature_valid"):
        checks.append(
            CheckResult(
                check_id="qr_rs256",
                title="IRP e-Invoice QR (RS256 Signature)",
                status="PASS",
                summary=(
                    f"Cryptographically verified against the local demo RSA-2048 IRP keypair "
                    f"(IRN {str(qr_metadata.get('irn', ''))[:12]}…). "
                    f"Production swaps in the official NIC-IRP public key."
                ),
                details={
                    "algorithm": qr_metadata.get("algorithm", "RS256"),
                    "issuer": qr_metadata.get("issuer"),
                    "irn": qr_metadata.get("irn"),
                    "irn_format_valid": qr_metadata.get("irn_format_valid"),
                    "jwt_sha256": qr_metadata.get("jwt_sha256"),
                    "llm_tokens_used": 0,
                    "key_source": qr_metadata.get("key_source", DEMO_IRP_KEY_SOURCE),
                    "key_label": qr_metadata.get("key_label", DEMO_IRP_KEY_LABEL),
                    "key_note": qr_metadata.get("key_note", DEMO_IRP_KEY_NOTE),
                },
                linked_field="signed_qr",
            )
        )
    elif not from_tier0 and qr_metadata and qr_metadata.get("qr_detected"):
        qr_kind = str(qr_metadata.get("qr_kind") or "NON_IRP_QR")
        qr_box = qr_metadata.get("qr_box_2d")
        if qr_box and not any(b.field_name == "signed_qr" for b in extraction.bounding_boxes):
            extraction.bounding_boxes.append(
                BBoxField(
                    field_name="signed_qr",
                    label="Detected QR Code",
                    value=qr_kind.replace("_", " "),
                    box_2d=qr_box,
                    status="ok",
                )
            )
        if qr_kind in ("TAMPERED_IRP_SIGNATURE", "INVALID_JWT_QR"):
            has_qr_fail = True
            compliance_codes.append("QR_SIGNATURE_INVALID")
            field_status["signed_qr"] = "error"
            checks.append(
                CheckResult(
                    check_id="qr_rs256",
                    title="IRP e-Invoice QR Forensic Check",
                    status="FAIL",
                    code="QR_SIGNATURE_INVALID",
                    summary=f"Tampered or invalid e-Invoice QR signature ({qr_kind}). {qr_metadata.get('reason', '')}".strip(),
                    details={"qr_kind": qr_kind, "reason": qr_metadata.get("reason")},
                    linked_field="signed_qr",
                )
            )
        elif qr_kind == "EXTERNAL_IRP_JWT_UNVERIFIED_KEY":
            claims = qr_metadata.get("unverified_claims") or {}
            mismatches: list[str] = []
            qr_seller = str(claims.get("SellerGstin", "")).strip().upper()
            qr_doc = str(claims.get("DocNo", "")).strip()
            qr_tot = _dec(claims.get("TotInvVal")) if claims.get("TotInvVal") is not None else None
            if qr_seller and sup_gstin and qr_seller != sup_gstin:
                mismatches.append(f"GSTIN QR={qr_seller} vs printed={sup_gstin}")
            if qr_doc and extraction.invoice_no and _norm_doc_token(qr_doc) != _norm_doc_token(extraction.invoice_no):
                mismatches.append(f"Invoice No QR={qr_doc} vs printed={extraction.invoice_no}")
            if qr_tot is not None and abs(qr_tot - printed_total) > Decimal("1.00"):
                mismatches.append(f"Total QR=₹{qr_tot:,.2f} vs printed=₹{printed_total:,.2f}")
            if mismatches:
                has_qr_fail = True
                compliance_codes.append("QR_OCR_CLAIMS_MISMATCH")
                field_status["signed_qr"] = "error"
                checks.append(
                    CheckResult(
                        check_id="qr_rs256",
                        title="IRP e-Invoice QR vs Printed OCR Cross-Check",
                        status="FAIL",
                        code="QR_OCR_CLAIMS_MISMATCH",
                        summary="Decoded e-Invoice QR claims disagree with printed invoice: " + "; ".join(mismatches) + ".",
                        details={"qr_kind": qr_kind, "mismatches": mismatches, "unverified_claims": claims},
                        linked_field="signed_qr",
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        check_id="qr_rs256",
                        title="IRP e-Invoice QR vs Printed OCR Cross-Check",
                        status="INFO",
                        summary="Decoded external NIC-IRP QR claims match printed GSTIN, Invoice No & Total (production IRP public cert not loaded in local sandbox).",
                        details={"qr_kind": qr_kind, "irn": claims.get("Irn")},
                        linked_field="signed_qr",
                    )
                )
        else:
            compliance_codes.append("UNSIGNED_NON_IRP_QR")
            field_status["signed_qr"] = "warn"
            label_desc = "UPI payment QR code" if qr_kind == "UPI_PAYMENT_QR" else "non-IRP QR barcode"
            checks.append(
                CheckResult(
                    check_id="qr_rs256",
                    title="QR Code Classification Check",
                    status="WARN",
                    code="UNSIGNED_NON_IRP_QR",
                    summary=f"Detected {label_desc}, not a cryptographically signed NIC-IRP e-Invoice IRN QR.",
                    details={"qr_kind": qr_kind, "reason": qr_metadata.get("reason")},
                    linked_field="signed_qr",
                )
            )
    elif not from_tier0 and extraction.has_qr:
        compliance_codes.append("UNREADABLE_OR_DECORATIVE_QR")
        field_status["signed_qr"] = "warn"
        checks.append(
            CheckResult(
                check_id="qr_rs256",
                title="Visual vs OpenCV QR Forensic Check",
                status="WARN",
                code="UNREADABLE_OR_DECORATIVE_QR",
                summary="Vision detected a printed QR graphic, but OpenCV could not decode a valid QR payload (blurry, decorative, or fake QR image — not a verifiable NIC-IRP e-Invoice).",
                details={"has_visual_qr": True, "opencv_qr_detected": False},
                linked_field="signed_qr",
            )
        )

    # ------------------------------------------------------------------
    # Check 1: GSTIN Luhn Mod-36 Checksum & Sec 32 Unregistered Tax Check
    # ------------------------------------------------------------------
    if sup_gstin:
        sup_ok, sup_expected = verify_gstin_checksum(sup_gstin)
        sup_regex_ok = is_gstin_structurally_valid(sup_gstin)
        if sup_ok and sup_regex_ok:
            checks.append(
                CheckResult(
                    check_id="supplier_gstin",
                    title="Supplier GSTIN Checksum (Mod-36)",
                    status="PASS",
                    summary=f"{sup_gstin} passed Luhn Mod-36 check digit & GSTN format validation.",
                    details={"supplier_gstin": sup_gstin, "state_code": sup_gstin[:2]},
                    linked_field="supplier_gstin",
                )
            )
        else:
            has_gstin_fail = True
            expected_valid_supplier_gstin = sup_expected
            compliance_codes.append("GSTIN_CHECKSUM_FAIL")
            field_status["supplier_gstin"] = "error"
            hint = f"Expected check digit '{sup_expected[-1]}' ({sup_expected})." if sup_expected else "Invalid length or alphabet."
            checks.append(
                CheckResult(
                    check_id="supplier_gstin",
                    title="Supplier GSTIN Checksum (Mod-36)",
                    status="FAIL",
                    code="GSTIN_CHECKSUM_FAIL",
                    summary=f"Corrupted GSTIN '{sup_gstin}' failed Luhn Mod-36 validation. {hint}",
                    details={
                        "printed_gstin": sup_gstin,
                        "expected_valid_gstin": sup_expected,
                        "printed_check_digit": sup_gstin[-1] if len(sup_gstin) == 15 else None,
                        "expected_check_digit": sup_expected[-1] if sup_expected else None,
                    },
                    linked_field="supplier_gstin",
                )
            )
    elif total_tax > Decimal("0.00"):
        has_gstin_fail = True
        compliance_codes.append("UNREGISTERED_TAX_COLLECTION_SEC32")
        field_status["supplier_gstin"] = "error"
        field_status["cgst_sgst_igst"] = "error"
        checks.append(
            CheckResult(
                check_id="supplier_gstin",
                title="Supplier GST Registration & Sec 32 Check",
                status="FAIL",
                code="UNREGISTERED_TAX_COLLECTION_SEC32",
                summary=(
                    f"Unregistered supplier ({extraction.supplier_gstin_raw or 'missing GSTIN'}) charged "
                    f"GST ₹{total_tax:,.2f}. Under CGST Act Sec 32(1) & Sec 16(2)(a), tax cannot be collected "
                    f"without a valid GSTIN and ₹{total_tax:,.2f} ITC is blocked."
                ),
                details={
                    "supplier_gstin_raw": extraction.supplier_gstin_raw,
                    "tax_charged": float(total_tax),
                    "section": "CGST Act Sec 32(1) & Sec 16(2)(a)",
                },
                linked_field="supplier_gstin",
            )
        )
    else:
        checks.append(
            CheckResult(
                check_id="supplier_gstin",
                title="Supplier GSTIN Checksum (Mod-36)",
                status="INFO",
                summary=f"No Indian supplier GSTIN present ({extraction.supplier_gstin_raw or 'Unregistered/Foreign'}). Evaluating Reverse Charge (RCM).",
                details={"supplier_gstin_raw": extraction.supplier_gstin_raw},
                linked_field="supplier_gstin",
            )
        )

    buyer_gstin = (extraction.buyer_gstin or "").strip().upper() or None
    if buyer_gstin:
        buyer_ok, buyer_expected = verify_gstin_checksum(buyer_gstin)
        if not buyer_ok:
            checks.append(
                CheckResult(
                    check_id="buyer_gstin",
                    title="Buyer GSTIN Checksum (Mod-36)",
                    status="WARN",
                    summary=f"Buyer GSTIN '{buyer_gstin}' failed Mod-36 check (expected {buyer_expected}).",
                    details={"printed_gstin": buyer_gstin, "expected_valid_gstin": buyer_expected},
                    linked_field="buyer_gstin",
                )
            )
            field_status["buyer_gstin"] = "warn"

    # ------------------------------------------------------------------
    # Check 2: Exact Decimal Arithmetic & Tax-Head Consistency
    # ------------------------------------------------------------------
    computed_total = taxable + total_tax
    diff = (printed_total - computed_total).quantize(TWO_PLACES)
    abs_diff = abs(diff)

    expected_tax_from_rate: Optional[Decimal] = None
    rate_tax_diff = Decimal("0.00")
    rate_tol = Decimal("1.00")
    if not extraction.rcm_applicable:
        if extraction.line_items and any(float(li.gst_rate or 0.0) > 0 for li in extraction.line_items):
            expected_tax_from_rate = sum(
                (
                    (_dec(li.taxable_value) * Decimal(str(li.gst_rate)) / Decimal("100")).quantize(
                        TWO_PLACES, rounding=ROUND_HALF_UP
                    )
                    for li in extraction.line_items
                ),
                Decimal("0.00"),
            )
            rate_tol = max(Decimal("1.00"), Decimal("0.05") * len(extraction.line_items))
            rate_tax_diff = abs(total_tax - expected_tax_from_rate)
        elif extraction.gst_rate and float(extraction.gst_rate) > 0:
            expected_tax_from_rate = (taxable * Decimal(str(extraction.gst_rate)) / Decimal("100")).quantize(
                TWO_PLACES, rounding=ROUND_HALF_UP
            )
            rate_tax_diff = abs(total_tax - expected_tax_from_rate)

    line_taxable_diff = Decimal("0.00")
    line_sum = Decimal("0.00")
    if extraction.line_items:
        line_sum = sum((_dec(li.taxable_value) for li in extraction.line_items), Decimal("0.00"))
        line_taxable_diff = abs(line_sum - taxable)

    if abs_diff > Decimal("1.00") or rate_tax_diff > rate_tol or line_taxable_diff > Decimal("1.00"):
        has_math_fail = True
        arithmetic_discrepancy = abs_diff if abs_diff > Decimal("1.00") else max(rate_tax_diff, line_taxable_diff)
        compliance_codes.append("ARITHMETIC_MISMATCH")
        field_status["total_value"] = "error"
        if abs_diff > Decimal("1.00"):
            math_summary = f"Printed total ₹{printed_total:,.2f} ≠ computed total ₹{computed_total:,.2f} (Δ = ₹{diff:+,.2f})."
        elif line_taxable_diff > Decimal("1.00"):
            math_summary = f"Line-item taxable sum ₹{line_sum:,.2f} ≠ header taxable ₹{taxable:,.2f} (Δ = ₹{(taxable - line_sum):+,.2f})."
        else:
            exp_tax = expected_tax_from_rate or Decimal("0.00")
            math_summary = f"Charged tax ₹{total_tax:,.2f} ≠ expected tax ₹{exp_tax:,.2f} from applicable GST rate(s) (Δ = ₹{(total_tax - exp_tax):+,.2f})."
        checks.append(
            CheckResult(
                check_id="arithmetic",
                title="Exact Decimal Arithmetic Verification",
                status="FAIL",
                code="ARITHMETIC_MISMATCH",
                summary=math_summary,
                details={
                    "taxable_value": float(taxable),
                    "cgst": float(cgst),
                    "sgst": float(sgst),
                    "igst": float(igst),
                    "computed_total": float(computed_total),
                    "printed_total": float(printed_total),
                    "difference": float(diff),
                    "expected_tax_at_rate": float(expected_tax_from_rate) if expected_tax_from_rate is not None else None,
                    "line_items_diff": float(line_taxable_diff),
                },
                linked_field="total_value",
            )
        )
    else:
        checks.append(
            CheckResult(
                check_id="arithmetic",
                title="Exact Decimal Arithmetic Verification",
                status="PASS",
                summary=f"Taxable ₹{taxable:,.2f} + Tax ₹{total_tax:,.2f} = ₹{computed_total:,.2f} matches printed total ₹{printed_total:,.2f}.",
                details={
                    "taxable_value": float(taxable),
                    "cgst": float(cgst),
                    "sgst": float(sgst),
                    "igst": float(igst),
                    "computed_total": float(computed_total),
                    "printed_total": float(printed_total),
                    "difference": float(diff),
                },
                linked_field="total_value",
            )
        )

    # Tax head check (Inter-state IGST vs Intra-state CGST+SGST) when both GSTINs present
    if sup_gstin and buyer_gstin and len(sup_gstin) == 15 and len(buyer_gstin) == 15 and total_tax > 0:
        same_state = sup_gstin[:2] == buyer_gstin[:2]
        if same_state and igst > 0:
            checks.append(
                CheckResult(
                    check_id="tax_head",
                    title="Place of Supply Tax-Head Check",
                    status="WARN",
                    summary=f"Intra-state supply (state {sup_gstin[:2]}) charged IGST ₹{igst:,.2f} instead of CGST+SGST.",
                    details={"supplier_state": sup_gstin[:2], "buyer_state": buyer_gstin[:2]},
                    linked_field="cgst_sgst_igst",
                )
            )
            field_status["cgst_sgst_igst"] = "warn"
        elif not same_state and (cgst > 0 or sgst > 0):
            checks.append(
                CheckResult(
                    check_id="tax_head",
                    title="Place of Supply Tax-Head Check",
                    status="WARN",
                    summary=f"Inter-state supply ({sup_gstin[:2]} → {buyer_gstin[:2]}) charged CGST+SGST instead of IGST.",
                    details={"supplier_state": sup_gstin[:2], "buyer_state": buyer_gstin[:2]},
                    linked_field="cgst_sgst_igst",
                )
            )
            field_status["cgst_sgst_igst"] = "warn"

    # ------------------------------------------------------------------
    # Check 3: Bitemporal GST 2.0 Rate Slab + HSN Override Validation
    # ------------------------------------------------------------------
    if extraction.line_items:
        line_checks = [
            (li.hsn_code or extraction.hsn_code, float(li.gst_rate), _dec(li.taxable_value))
            for li in extraction.line_items
        ]
    else:
        line_checks = [(extraction.hsn_code, float(extraction.gst_rate), taxable)]

    slab_failures: list[dict[str, Any]] = []
    hsn_override_failures: list[dict[str, Any]] = []
    seen_slab_keys: set[tuple[str, float]] = set()
    line_overcharge_delta = Decimal("0.00")

    for hsn_val, rate_val, line_taxable in line_checks:
        res = evaluate_bitemporal_slab(rate_val, eval_date, hsn_code=hsn_val, policy=pol)
        if not res["is_valid"]:
            if res["code"] == "HSN_RATE_OVERRIDE_MISMATCH":
                allowed_max = max(res["valid_slabs"]) if res["valid_slabs"] else 0.0
                excess_rate = Decimal(str(max(0.0, rate_val - allowed_max)))
                line_overcharge_delta += (line_taxable * excess_rate / Decimal("100")).quantize(
                    TWO_PLACES, rounding=ROUND_HALF_UP
                )
                hsn_override_failures.append({**res, "line_taxable": float(line_taxable)})
            else:
                k = (normalize_hsn_digits(hsn_val), round(rate_val, 2))
                if k not in seen_slab_keys:
                    seen_slab_keys.add(k)
                    slab_failures.append(res)

    if hsn_override_failures:
        has_slab_fail = True
        compliance_codes.append("HSN_RATE_OVERRIDE_MISMATCH")
        field_status["gst_rate"] = "error"
        field_status["hsn_code"] = "error"
        first = hsn_override_failures[0]
        checks.append(
            CheckResult(
                check_id="gst2_slab",
                title="HSN Rate Override Rule (Bitemporal Policy)",
                status="FAIL",
                code="HSN_RATE_OVERRIDE_MISMATCH",
                summary=(
                    f"HSN {first['hsn_code']} charged {first['gst_rate']:g}% on {eval_date.isoformat()}, "
                    f"violating active policy override (allowed: {first['valid_slabs']}%). "
                    f"Line excess tax: ₹{line_overcharge_delta:,.2f}."
                ),
                details={
                    "effective_date": eval_date.isoformat(),
                    "policy_version_id": policy_version_id,
                    "violations": hsn_override_failures,
                    "line_overcharge_delta": float(line_overcharge_delta),
                    "valid_slabs": first["valid_slabs"],
                    "regime": first["regime"],
                },
                linked_field="gst_rate",
            )
        )
    if slab_failures:
        has_slab_fail = True
        compliance_codes.append("GST2_LEGACY_SLAB")
        field_status["gst_rate"] = "error"
        bad_rates = ", ".join(sorted({f"{f['gst_rate']:g}%" for f in slab_failures}))
        valid_slabs = sorted(pol.gst2_valid_slabs if eval_date >= cutoff_date else pol.pre_gst2_valid_slabs)
        checks.append(
            CheckResult(
                check_id="gst2_slab_legacy" if hsn_override_failures else "gst2_slab",
                title="GST 2.0 Rate Slab Rule (Bitemporal)",
                status="FAIL",
                code="GST2_LEGACY_SLAB",
                summary=f"Legacy slab {bad_rates} is invalid on {eval_date.isoformat()} (GST 2.0 abolished 12%/28% w.e.f. {cutoff_date.isoformat()}; valid slabs: {valid_slabs}).",
                details={
                    "effective_date": eval_date.isoformat(),
                    "cutoff_date": cutoff_date.isoformat(),
                    "policy_version_id": policy_version_id,
                    "invalid_rates": sorted({f["gst_rate"] for f in slab_failures}),
                    "valid_slabs": valid_slabs,
                    "regime": slab_failures[0]["regime"],
                },
                linked_field="gst_rate",
            )
        )

    if not hsn_override_failures and not slab_failures:
        matched_ov = match_active_hsn_override(extraction.hsn_code, eval_date, pol)
        regime_label = (
            f"HSN Override ({matched_ov.hsn_prefix})"
            if matched_ov
            else ("GST 2.0" if eval_date >= cutoff_date else "Pre-Reform GST")
        )
        valid_set = (
            sorted({round(float(r), 2) for r in matched_ov.allowed_rates})
            if matched_ov
            else sorted(pol.gst2_valid_slabs if eval_date >= cutoff_date else pol.pre_gst2_valid_slabs)
        )
        checks.append(
            CheckResult(
                check_id="gst2_slab",
                title="GST 2.0 Rate Slab Rule (Bitemporal)",
                status="PASS",
                summary=f"Rate {extraction.gst_rate:g}% is valid under {regime_label} on {eval_date.isoformat()} (allowed: {valid_set}).",
                details={
                    "effective_date": eval_date.isoformat(),
                    "cutoff_date": cutoff_date.isoformat(),
                    "policy_version_id": policy_version_id,
                    "checked_rates": sorted({round(r, 2) for _, r, _ in line_checks}),
                    "valid_slabs": valid_set,
                    "regime": regime_label,
                    "override_applied": matched_ov.model_dump() if matched_ov else None,
                },
                linked_field="gst_rate",
            )
        )

    # ------------------------------------------------------------------
    # Check 4: Reverse Charge Mechanism (RCM) & Rule 47A Clock
    # ------------------------------------------------------------------
    is_foreign = _is_foreign_supplier(extraction)
    is_gta = _is_domestic_gta(extraction)
    is_rcm = total_tax == Decimal("0.00") and (
        (sup_gstin is None and (is_foreign or is_gta or extraction.rcm_applicable))
        or extraction.rcm_applicable
    )

    if is_rcm:
        has_rcm_warn = True
        rcm_days = int(pol.rcm_self_invoice_days)
        if inv_date:
            deadline = inv_date + timedelta(days=rcm_days)
            rcm_self_invoice_deadline = deadline.isoformat()
            rcm_days_remaining = (deadline - ref_date).days
            clock_label = (
                f"{rcm_days_remaining}d left"
                if rcm_days_remaining >= 0
                else f"OVERDUE by {abs(rcm_days_remaining)}d — Sec 50 interest risk"
            )
            deadline_text = f"by {rcm_self_invoice_deadline} ({clock_label})"
        else:
            rcm_self_invoice_deadline = None
            rcm_days_remaining = None
            deadline_text = f"within {rcm_days}d of receipt (WARNING: invoice date missing/unparseable)"
            compliance_codes.append("RCM_INVOICE_DATE_MISSING")
            field_status["invoice_date"] = field_status.get("invoice_date", "warn")
        field_status["supplier_gstin"] = field_status.get("supplier_gstin", "warn")
        field_status["gst_rate"] = field_status.get("gst_rate", "warn")

        if is_foreign:
            imp_rate = Decimal(str(pol.rcm_import_rate_pct))
            rcm_cash_liability = (taxable * imp_rate / Decimal("100")).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
            compliance_codes.extend(
                [
                    "RCMIMP_30DAY_CLOCK",
                    "RULE_47A_SELF_INVOICE",
                    "IMPORT_OF_SERVICES_IGST_CASH_LEDGER_ONLY",
                ]
            )
            checks.append(
                CheckResult(
                    check_id="rcm_rule47a",
                    title="RCM Import of Services & Rule 47A Clock",
                    status="WARN",
                    code="RCMIMP_30DAY_CLOCK",
                    summary=f"Foreign SaaS import requires self-invoice {deadline_text} & IGST ₹{rcm_cash_liability:,.2f} ({imp_rate:g}%) via Cash Ledger only.",
                    details={
                        "rcm_type": "IMPORT_OF_SERVICES",
                        "applicable_rate_pct": float(imp_rate),
                        "rcm_igst_payable": float(rcm_cash_liability),
                        "self_invoice_deadline": rcm_self_invoice_deadline,
                        "self_invoice_window_days": rcm_days,
                        "days_remaining": rcm_days_remaining,
                        "invoice_date_missing": inv_date is None,
                        "reference_date": ref_date.isoformat(),
                        "gstr3b_table": "Table 3.1(d) / ITC Table 4(A)(2)",
                    },
                    linked_field="supplier_gstin",
                )
            )
        else:
            gta_rate = Decimal(str(pol.rcm_gta_rate_pct))
            rcm_cash_liability = (taxable * gta_rate / Decimal("100")).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
            cgst_payable = (rcm_cash_liability / 2).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)
            sgst_payable = rcm_cash_liability - cgst_payable
            compliance_codes.extend(
                [
                    "RCMDOM_30DAY_CLOCK",
                    "RULE_47A_SELF_INVOICE",
                    "GSTR3B_TABLE_3_1_D_CASH_LEDGER_ONLY",
                ]
            )
            checks.append(
                CheckResult(
                    check_id="rcm_rule47a",
                    title="Domestic GTA RCM & Rule 47A Clock",
                    status="WARN",
                    code="RCMDOM_30DAY_CLOCK",
                    summary=f"Unregistered GTA supply requires self-invoice {deadline_text} & GST ₹{rcm_cash_liability:,.2f} ({gta_rate:g}% CGST+SGST) via Cash Ledger only.",
                    details={
                        "rcm_type": "DOMESTIC_GTA",
                        "applicable_rate_pct": float(gta_rate),
                        "rcm_tax_payable": float(rcm_cash_liability),
                        "cgst_payable": float(cgst_payable),
                        "sgst_payable": float(sgst_payable),
                        "self_invoice_deadline": rcm_self_invoice_deadline,
                        "self_invoice_window_days": rcm_days,
                        "days_remaining": rcm_days_remaining,
                        "invoice_date_missing": inv_date is None,
                        "reference_date": ref_date.isoformat(),
                        "gstr3b_table": "Table 3.1(d) / ITC Table 4(A)(3)",
                    },
                    linked_field="supplier_gstin",
                )
            )

    # ------------------------------------------------------------------
    # Router Tier, Final Verdict & Exact ₹ ITC Exposure
    # ------------------------------------------------------------------
    escalated_from: Optional[str] = None
    if has_qr_fail or has_gstin_fail or has_math_fail:
        router_tier = "TIER_3_HUMAN_REVIEW"
        escalated_from = "TIER_2_MULTIMODAL"
        decision = "BLOCK"
        itc_eligible = Decimal("0.00")
        itc_at_risk = total_tax
    elif has_slab_fail:
        router_tier = "TIER_2_MULTIMODAL"
        decision = "BLOCK"
        itc_eligible = Decimal("0.00")
        itc_at_risk = total_tax
    elif has_rcm_warn:
        router_tier = "TIER_2_MULTIMODAL"
        decision = "WARN_BLOCK"
        itc_eligible = Decimal("0.00")
        itc_at_risk = rcm_cash_liability
    else:
        router_tier = "TIER_0_FAST_PATH" if from_tier0 else "TIER_2_MULTIMODAL"
        decision = "PASS"
        itc_eligible = total_tax
        itc_at_risk = Decimal("0.00")

    _update_bbox_statuses(extraction, field_status)

    return VerificationReport(
        router_tier=router_tier,  # type: ignore[arg-type]
        escalated_from=escalated_from,
        decision=decision,  # type: ignore[arg-type]
        compliance_codes=compliance_codes,
        checks=checks,
        itc_eligible=float(itc_eligible),
        itc_at_risk=float(itc_at_risk),
        rcm_cash_liability=float(rcm_cash_liability),
        rcm_self_invoice_deadline=rcm_self_invoice_deadline,
        rcm_days_remaining=rcm_days_remaining,
        expected_valid_supplier_gstin=expected_valid_supplier_gstin,
        arithmetic_discrepancy=float(arithmetic_discrepancy),
        effective_eval_date=eval_date.isoformat(),
        qr_verified=bool(from_tier0 and qr_metadata and qr_metadata.get("signature_valid")),
        qr_metadata=qr_metadata or {},
        policy_version_id=policy_version_id,
    )
