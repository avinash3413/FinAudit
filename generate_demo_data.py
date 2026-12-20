#!/usr/bin/env python3
"""
FinAudit Synthetic Demo Data Generator
======================================
Self-contained generator producing synthetic Indian B2B GST test data,
RSA-2048 IRP keys, 1240x1754 invoice PNGs, Purchase Register CSV (12 rows),
GSTR-2B JSON (11 rows), and Canary Eval ground_truth.json.

Dependencies: reportlab, pillow, qrcode, cryptography, pyjwt
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import random
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import jwt
import qrcode
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from PIL import Image, ImageDraw, ImageFilter, ImageFont
from reportlab.lib import colors as rl_colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas


# ---------------------------------------------------------------------------
# Paths & Constants
# ---------------------------------------------------------------------------

ROOT_DIR = Path(__file__).resolve().parent
DEMO_DIR = ROOT_DIR / "demo_data"
KEYS_DIR = DEMO_DIR / "keys"
INVOICES_DIR = DEMO_DIR / "invoices"

PRIVATE_KEY_PATH = KEYS_DIR / "irp_private_key.pem"
PUBLIC_KEY_PATH = KEYS_DIR / "irp_public_key.pem"
INV01_JSON_PATH = INVOICES_DIR / "01_einvoice_valid_qr.json"
PR_CSV_PATH = DEMO_DIR / "purchase_register.csv"
GSTR2B_JSON_PATH = DEMO_DIR / "gstr2b.json"
GROUND_TRUTH_PATH = DEMO_DIR / "ground_truth.json"

IMG_W, IMG_H = 1240, 1754
GSTIN_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


# ---------------------------------------------------------------------------
# Pure Python Luhn Mod-36 GSTIN Check-Character Calculator
# ---------------------------------------------------------------------------

def compute_gstin_check_digit(prefix14: str) -> str:
    """
    Compute the official Indian GSTN Luhn Mod-36 check character for a
    14-character GSTIN prefix (2-digit state + 10-char PAN + entity + 'Z').
    """
    clean = prefix14.strip().upper()
    if len(clean) != 14:
        raise ValueError(f"Expected 14-char GSTIN prefix, got {len(clean)}: {clean!r}")
    factor = 1
    total = 0
    modulus = len(GSTIN_ALPHABET)  # 36
    for ch in clean:
        if ch not in GSTIN_ALPHABET:
            raise ValueError(f"Invalid GSTIN character {ch!r} in {clean!r}")
        code_point = GSTIN_ALPHABET.index(ch)
        addend = factor * code_point
        factor = 2 if factor == 1 else 1
        addend = (addend // modulus) + (addend % modulus)
        total += addend
    remainder = total % modulus
    check_code_point = (modulus - remainder) % modulus
    return GSTIN_ALPHABET[check_code_point]


def make_valid_gstin(prefix_or_gstin: str) -> str:
    """Compute and attach a valid Mod-36 15th check digit to a 14/15-char GSTIN."""
    clean = prefix_or_gstin.strip().upper()
    if len(clean) not in (14, 15):
        raise ValueError(f"GSTIN input must be 14 or 15 chars, got {clean!r}")
    prefix14 = clean[:14]
    return prefix14 + compute_gstin_check_digit(prefix14)


def verify_gstin_checksum(gstin: str) -> bool:
    """Return True iff `gstin` is 15 chars and passes Luhn Mod-36 validation."""
    clean = gstin.strip().upper()
    if len(clean) != 15 or any(c not in GSTIN_ALPHABET for c in clean):
        return False
    return clean[14] == compute_gstin_check_digit(clean[:14])


def corrupt_gstin_checksum(prefix14: str) -> tuple[str, str]:
    """Return (corrupted_gstin, valid_gstin) guaranteed to fail Mod-36 check."""
    valid = make_valid_gstin(prefix14)
    bad_idx = (GSTIN_ALPHABET.index(valid[14]) + 5) % len(GSTIN_ALPHABET)
    return valid[:14] + GSTIN_ALPHABET[bad_idx], valid


def compute_irn(seller_gstin: str, fy: str, doc_type: str, doc_no: str) -> str:
    """Generate deterministic 64-char lowercase hex IRN (SHA-256)."""
    raw = f"{seller_gstin}|{fy}|{doc_type}|{doc_no}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


# ---------------------------------------------------------------------------
# RSA-2048 Keypair & PyJWT RS256 Helpers
# ---------------------------------------------------------------------------

def generate_rsa_keypair(force_regen: bool = False) -> tuple[bytes, bytes]:
    """Load existing or generate demo RSA-2048 keypair under demo_data/keys/."""
    if not force_regen and PRIVATE_KEY_PATH.exists() and PUBLIC_KEY_PATH.exists():
        return PRIVATE_KEY_PATH.read_bytes(), PUBLIC_KEY_PATH.read_bytes()
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    PRIVATE_KEY_PATH.write_bytes(private_pem)
    PUBLIC_KEY_PATH.write_bytes(public_pem)
    return private_pem, public_pem


# ---------------------------------------------------------------------------
# Font & Formatting Utilities
# ---------------------------------------------------------------------------

def _locate_fonts() -> tuple[tuple[str, int] | None, tuple[str, int] | None, tuple[str, int] | None]:
    reg_candidates: list[tuple[str, int]] = [
        ("/System/Library/Fonts/HelveticaNeue.ttc", 0),
        ("/System/Library/Fonts/Helvetica.ttc", 0),
        ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 0),
        ("/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf", 0),
        ("/System/Library/Fonts/Supplemental/Arial.ttf", 0),
        ("C:/Windows/Fonts/arial.ttf", 0),
    ]
    bold_candidates: list[tuple[str, int]] = [
        ("/System/Library/Fonts/HelveticaNeue.ttc", 1),
        ("/System/Library/Fonts/Helvetica.ttc", 1),
        ("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 0),
        ("/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf", 0),
        ("/System/Library/Fonts/Supplemental/Arial Bold.ttf", 0),
        ("C:/Windows/Fonts/arialbd.ttf", 0),
    ]
    mono_candidates: list[tuple[str, int]] = [
        ("/System/Library/Fonts/Courier.ttc", 0),
        ("/System/Library/Fonts/Supplemental/Courier New.ttf", 0),
        ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 0),
        ("/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf", 0),
        ("C:/Windows/Fonts/cour.ttf", 0),
    ]
    reg = next((c for c in reg_candidates if os.path.exists(c[0])), None)
    bold = next((c for c in bold_candidates if os.path.exists(c[0])), reg)
    mono = next((c for c in mono_candidates if os.path.exists(c[0])), reg)
    return reg, bold, mono


REG_FONT_SPEC, BOLD_FONT_SPEC, MONO_FONT_SPEC = _locate_fonts()


def pil_font(size: int, bold: bool = False, mono: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    spec = MONO_FONT_SPEC if mono else (BOLD_FONT_SPEC if bold else REG_FONT_SPEC)
    if spec:
        try:
            return ImageFont.truetype(spec[0], size=size, index=spec[1])
        except OSError:
            pass
    try:
        return ImageFont.load_default(size=size)
    except TypeError:
        return ImageFont.load_default()


def font_supports_rupee(font: ImageFont.FreeTypeFont | ImageFont.ImageFont) -> bool:
    try:
        im_r = Image.new("L", (28, 28), 0)
        ImageDraw.Draw(im_r).text((2, 2), "₹", font=font, fill=255)
        im_t = Image.new("L", (28, 28), 0)
        ImageDraw.Draw(im_t).text((2, 2), "\uffff", font=font, fill=255)
        return im_r.tobytes() != im_t.tobytes()
    except Exception:
        return False


def format_inr(amount: float, symbol: str = "₹") -> str:
    neg = amount < 0
    val = abs(amount)
    whole, frac = f"{val:.2f}".split(".")
    if len(whole) > 3:
        last3 = whole[-3:]
        rest = whole[:-3]
        parts = []
        while len(rest) > 2:
            parts.append(rest[-2:])
            rest = rest[:-2]
        if rest:
            parts.append(rest)
        whole_fmt = ",".join(reversed(parts)) + "," + last3
    else:
        whole_fmt = whole
    return f"{'-' if neg else ''}{symbol}{whole_fmt}.{frac}"


# ---------------------------------------------------------------------------
# Invoice Models & Rendering (1240x1754 PNGs + optional ReportLab PDF)
# ---------------------------------------------------------------------------

@dataclass
class LineItem:
    sl: int
    description: str
    hsn_code: str
    qty: float
    unit: str
    rate: float
    taxable_value: float
    gst_rate: float
    cgst: float
    sgst: float
    igst: float


@dataclass
class InvoiceDoc:
    filename: str
    doc_type: str  # INV or CN
    invoice_no: str
    invoice_date: str  # YYYY-MM-DD
    seller_name: str
    seller_gstin: str
    seller_address: str
    seller_state: str
    buyer_name: str
    buyer_gstin: str
    buyer_address: str
    buyer_state: str
    place_of_supply: str
    items: list[LineItem]
    taxable_value: float
    cgst: float
    sgst: float
    igst: float
    total_value: float
    category: str
    hsn_code: str
    rcm_applicable: bool = False
    badge_text: str = "TAX INVOICE"
    header_hex: str = "#0F2942"
    irn: str | None = None
    ack_no: str | None = None
    ack_date: str | None = None
    qr_payload: str | None = None
    notes: list[str] | None = None


def build_qr_object(payload: str) -> qrcode.QRCode:
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=6,
        border=3,
    )
    qr.add_data(payload)
    qr.make(fit=True)
    return qr


def render_invoice_png(doc: InvoiceDoc) -> tuple[Image.Image, tuple[int, int, int, int] | None, qrcode.QRCode | None]:
    """Render a crisp 1240x1754 Indian B2B GST invoice PNG; return (image, qr_bbox, qr_obj)."""
    img = Image.new("RGB", (IMG_W, IMG_H), (255, 255, 255))
    d = ImageDraw.Draw(img)

    f_title = pil_font(33, bold=True)
    f_h2 = pil_font(23, bold=True)
    f_h3 = pil_font(19, bold=True)
    f_body = pil_font(18, bold=False)
    f_body_b = pil_font(18, bold=True)
    f_small = pil_font(15, bold=False)
    f_mono = pil_font(17, mono=True)

    rupee = "₹" if font_supports_rupee(f_body) else "Rs. "
    # Leverage reportlab color parsing for consistent corporate palette
    rl_rgb = rl_colors.HexColor(doc.header_hex)
    accent = (int(rl_rgb.red * 255), int(rl_rgb.green * 255), int(rl_rgb.blue * 255))

    M = 60

    # Header banner
    d.rectangle([M, 52, IMG_W - M, 174], fill=accent)
    d.text((M + 24, 70), doc.seller_name, font=f_title, fill=(255, 255, 255))
    d.text((M + 24, 118), doc.seller_address, font=f_small, fill=(224, 232, 245))

    bw = d.textlength(doc.badge_text, font=f_h3) + 32
    d.rectangle([IMG_W - M - bw - 20, 70, IMG_W - M - 20, 116], fill=(255, 255, 255))
    d.text((IMG_W - M - bw - 4, 81), doc.badge_text, font=f_h3, fill=accent)

    # Metadata & optional QR block
    y = 198
    qr_bbox: tuple[int, int, int, int] | None = None
    qr_obj: qrcode.QRCode | None = None

    if doc.qr_payload:
        qr_obj = build_qr_object(doc.qr_payload)
        qr_img = qr_obj.make_image(fill_color="black", back_color="white").convert("RGB")
        # Ensure exact fit inside right side of metadata box without blurry interpolation
        target_max = 360
        if qr_img.width > target_max or qr_img.width < 300:
            scale_px = max(3, target_max // len(qr_obj.get_matrix()))
            qr_obj = qrcode.QRCode(
                version=None,
                error_correction=qrcode.constants.ERROR_CORRECT_M,
                box_size=scale_px,
                border=3,
            )
            qr_obj.add_data(doc.qr_payload)
            qr_obj.make(fit=True)
            qr_img = qr_obj.make_image(fill_color="black", back_color="white").convert("RGB")

        box_h = max(240, qr_img.height + 28)
        d.rectangle([M, y, IMG_W - M, y + box_h], outline=(180, 192, 206), width=2, fill=(248, 250, 252))

        qx = IMG_W - M - qr_img.width - 14
        qy = y + (box_h - qr_img.height) // 2
        img.paste(qr_img, (qx, qy))
        qr_bbox = (qx, qy, qx + qr_img.width, qy + qr_img.height)

        d.text((M + 20, y + 18), f"Seller GSTIN : {doc.seller_gstin}", font=f_body_b, fill=(15, 23, 42))
        d.text((M + 20, y + 50), f"Invoice No   : {doc.invoice_no}", font=f_body_b, fill=(15, 23, 42))
        d.text((M + 20, y + 82), f"Invoice Date : {doc.invoice_date}", font=f_body_b, fill=(15, 23, 42))
        d.text((M + 20, y + 114), f"Seller State : {doc.seller_state}  |  POS: {doc.place_of_supply}", font=f_body, fill=(30, 41, 59))
        d.text((M + 20, y + 146), f"Ack No / Dt  : {doc.ack_no}  ({doc.ack_date})", font=f_small, fill=(51, 65, 85))
        d.text((M + 20, y + 178), "IRN (64-char SHA-256):", font=f_small, fill=(15, 23, 42))
        d.text((M + 20, y + 200), doc.irn or "", font=f_mono, fill=(15, 23, 42))
        d.text((M + 20, y + 226), "Signed IRP e-Invoice QR (RS256 JWT)", font=f_small, fill=(71, 85, 105))
        y += box_h + 22
    else:
        box_h = 158
        d.rectangle([M, y, IMG_W - M, y + box_h], outline=(180, 192, 206), width=2, fill=(248, 250, 252))
        d.text((M + 20, y + 18), f"Seller GSTIN : {doc.seller_gstin}", font=f_body_b, fill=(15, 23, 42))
        d.text((M + 20, y + 52), f"Seller State : {doc.seller_state}", font=f_body, fill=(30, 41, 59))
        rcm_col = (185, 28, 28) if doc.rcm_applicable else (30, 41, 59)
        d.text((M + 20, y + 86), f"Reverse Charge (RCM) : {'YES' if doc.rcm_applicable else 'NO'}", font=f_body_b, fill=rcm_col)
        d.text((M + 20, y + 120), "Payment Terms : Net 30 Days  |  Mode: NEFT / Wire", font=f_small, fill=(100, 116, 139))

        d.text((690, y + 18), f"Invoice No   : {doc.invoice_no}", font=f_body_b, fill=(15, 23, 42))
        d.text((690, y + 52), f"Invoice Date : {doc.invoice_date}", font=f_body_b, fill=(15, 23, 42))
        d.text((690, y + 86), f"Place of Supply : {doc.place_of_supply}", font=f_body, fill=(30, 41, 59))
        d.text((690, y + 120), f"Doc Type : {doc.doc_type}  |  Primary HSN/SAC: {doc.hsn_code}", font=f_small, fill=(71, 85, 105))
        y += box_h + 22

    # Buyer Box
    d.rectangle([M, y, IMG_W - M, y + 134], outline=(180, 192, 206), width=2, fill=(255, 255, 255))
    d.text((M + 20, y + 14), "Billed To (Recipient):", font=f_small, fill=(100, 116, 139))
    d.text((M + 20, y + 40), doc.buyer_name, font=f_h2, fill=(15, 23, 42))
    d.text((M + 20, y + 74), doc.buyer_address, font=f_body, fill=(51, 65, 85))
    d.text((M + 20, y + 104), f"Buyer GSTIN : {doc.buyer_gstin}   |   State : {doc.buyer_state}", font=f_body_b, fill=(15, 23, 42))
    y += 162

    # Line Items Table
    cols = [M, M + 48, M + 448, M + 560, M + 630, M + 770, M + 918, M + 995, IMG_W - M]
    headers = ["#", "Item Description", "HSN/SAC", "Qty", "Rate", "Taxable", "GST%", "Tax Amt"]
    d.rectangle([M, y, IMG_W - M, y + 48], fill=(30, 58, 95))
    for idx, hdr in enumerate(headers):
        if idx <= 2:
            d.text((cols[idx] + 10, y + 14), hdr, font=f_body_b, fill=(255, 255, 255))
        else:
            tw = d.textlength(hdr, font=f_body_b)
            d.text((cols[idx + 1] - tw - 10, y + 14), hdr, font=f_body_b, fill=(255, 255, 255))
    y += 48

    row_h = 64
    for it in doc.items:
        bg = (255, 255, 255) if it.sl % 2 == 1 else (248, 250, 252)
        d.rectangle([M, y, IMG_W - M, y + row_h], fill=bg, outline=(203, 213, 225), width=1)
        d.text((cols[0] + 12, y + 20), str(it.sl), font=f_body, fill=(15, 23, 42))
        d.text((cols[1] + 10, y + 20), it.description[:36], font=f_body, fill=(15, 23, 42))
        d.text((cols[2] + 10, y + 20), it.hsn_code, font=f_mono, fill=(15, 23, 42))

        rvals = [
            f"{it.qty:g}",
            format_inr(it.rate, rupee),
            format_inr(it.taxable_value, rupee),
            f"{it.gst_rate:.0f}%",
            format_inr(it.cgst + it.sgst + it.igst, rupee),
        ]
        for off, val in enumerate(rvals):
            tw = d.textlength(val, font=f_body)
            d.text((cols[4 + off] - tw - 10, y + 20), val, font=f_body, fill=(15, 23, 42))
        y += row_h

    # Totals Box
    y_tot = y + 32
    box_x = 684
    tot_rows = [
        ("Taxable Value", format_inr(doc.taxable_value, rupee), False),
        ("CGST", format_inr(doc.cgst, rupee), False),
        ("SGST", format_inr(doc.sgst, rupee), False),
        ("IGST", format_inr(doc.igst, rupee), False),
        ("GRAND TOTAL", format_inr(doc.total_value, rupee), True),
    ]
    for label, val, is_bold in tot_rows:
        fill = accent if is_bold else (255, 255, 255)
        fg = (255, 255, 255) if is_bold else (15, 23, 42)
        fnt = f_h3 if is_bold else f_body
        d.rectangle([box_x, y_tot, IMG_W - M, y_tot + 46], fill=fill, outline=(180, 192, 206), width=1)
        d.text((box_x + 16, y_tot + 12), label, font=fnt, fill=fg)
        tw = d.textlength(val, font=fnt)
        d.text((IMG_W - M - tw - 16, y_tot + 12), val, font=fnt, fill=fg)
        y_tot += 46

    # Left Commercial Terms (word-wrapped cleanly left of totals box)
    y_note = y + 36
    d.text((M, y_note), "Commercial Terms & Remittance:", font=f_body_b, fill=(15, 23, 42))
    y_note += 30
    max_note_w = box_x - M - 24
    for note in (doc.notes or []):
        text = f"• {note.replace('₹', rupee)}"
        words = text.split(" ")
        line = ""
        for w in words:
            cand = f"{line} {w}".strip()
            if d.textlength(cand, font=f_small) <= max_note_w:
                line = cand
            else:
                d.text((M, y_note), line, font=f_small, fill=(51, 65, 85))
                y_note += 24
                line = f"  {w}"
        if line:
            d.text((M, y_note), line, font=f_small, fill=(51, 65, 85))
            y_note += 26

    # Footer Signature
    d.line([M, 1556, IMG_W - M, 1556], fill=(203, 213, 225), width=2)
    d.text((M, 1580), "Computer-generated commercial document. Subject to local jurisdiction. E. & O.E.", font=f_small, fill=(100, 116, 139))
    sig = f"For {doc.seller_name}"
    tw = d.textlength(sig, font=f_body_b)
    d.text((IMG_W - M - tw, 1580), sig, font=f_body_b, fill=(15, 23, 42))
    d.text((IMG_W - M - 180, 1656), "Authorised Signatory", font=f_small, fill=(71, 85, 105))

    return img, qr_bbox, qr_obj


def render_foreign_saas_invoice_png(doc: InvoiceDoc) -> Image.Image:
    """Render an authentic US Delaware B2B SaaS commercial invoice with zero Indian GST/RCM hints."""
    img = Image.new("RGB", (IMG_W, IMG_H), (255, 255, 255))
    d = ImageDraw.Draw(img)

    f_title = pil_font(34, bold=True)
    f_h2 = pil_font(22, bold=True)
    f_h3 = pil_font(19, bold=True)
    f_body = pil_font(18, bold=False)
    f_body_b = pil_font(18, bold=True)
    f_small = pil_font(15, bold=False)
    f_xs = pil_font(13, bold=True)
    f_mono = pil_font(17, mono=True)

    rupee = "₹" if font_supports_rupee(f_body) else "Rs. "
    rl_rgb = rl_colors.HexColor(doc.header_hex)
    accent = (int(rl_rgb.red * 255), int(rl_rgb.green * 255), int(rl_rgb.blue * 255))
    ink = (15, 23, 42)
    muted = (100, 116, 139)
    border = (203, 213, 225)
    soft_bg = (248, 250, 252)

    M = 64

    # Clean SaaS Top Header Band
    d.rectangle([0, 0, IMG_W, 14], fill=accent)
    d.text((M, 58), "CloudVector Inc.", font=f_title, fill=ink)
    d.text((M, 104), doc.seller_address, font=f_small, fill=muted)
    d.text((M, 128), "US Federal EIN: 84-3920148   |   Delaware C-Corporation   |   billing@cloudvector.io", font=f_small, fill=muted)

    badge_lbl = doc.badge_text
    bw = d.textlength(badge_lbl, font=f_h3) + 36
    d.rectangle([IMG_W - M - bw, 62, IMG_W - M, 108], fill=accent)
    d.text((IMG_W - M - bw + 18, 73), badge_lbl, font=f_h3, fill=(255, 255, 255))

    d.line([M, 170, IMG_W - M, 170], fill=border, width=2)

    # Two-Column Bill To & Invoice Metadata Block (authentic US SaaS layout — no GSTIN/RCM/SAC hints)
    y = 198
    box_h = 186
    left_w = 610
    d.rectangle([M, y, M + left_w, y + box_h], outline=border, width=1, fill=soft_bg)
    d.text((M + 20, y + 16), "BILL TO", font=f_xs, fill=muted)
    d.text((M + 20, y + 42), doc.buyer_name, font=f_h2, fill=ink)
    d.text((M + 20, y + 78), doc.buyer_address, font=f_small, fill=(51, 65, 85))
    d.text((M + 20, y + 104), "India", font=f_small, fill=(51, 65, 85))
    d.text((M + 20, y + 138), f"Customer Tax ID: {doc.buyer_gstin}", font=f_body_b, fill=ink)

    rx = M + left_w + 24
    d.rectangle([rx, y, IMG_W - M, y + box_h], outline=border, width=1, fill=(255, 255, 255))
    meta_rows = [
        ("Invoice Number", doc.invoice_no, True),
        ("Invoice Date", doc.invoice_date, True),
        ("Payment Terms", "Net 30 Days (Due 2027-01-09)", False),
        ("Currency", "INR (Multi-Currency Settlement)", False),
        ("Jurisdiction", "Delaware, United States", False),
    ]
    my = y + 18
    for lbl, val, bold_val in meta_rows:
        d.text((rx + 18, my), lbl, font=f_small, fill=muted)
        v_font = f_mono if bold_val else f_small
        vw = d.textlength(val, font=v_font)
        d.text((IMG_W - M - vw - 18, my), val, font=v_font, fill=ink)
        my += 32

    y += box_h + 34

    # Subscription Line Items Table (authentic US SaaS columns — no Indian HSN/SAC or GST% columns)
    cols = [M, M + 52, M + 540, M + 740, M + 820, M + 966, IMG_W - M]
    headers = ["#", "Subscription / Cloud Service", "Billing Cycle", "Qty", "Unit Price", "Amount"]
    d.rectangle([M, y, IMG_W - M, y + 48], fill=accent)
    for idx, hdr in enumerate(headers):
        if idx <= 2:
            d.text((cols[idx] + 12, y + 14), hdr, font=f_body_b, fill=(255, 255, 255))
        else:
            tw = d.textlength(hdr, font=f_body_b)
            d.text((cols[idx + 1] - tw - 12, y + 14), hdr, font=f_body_b, fill=(255, 255, 255))
    y += 48

    row_h = 68
    for it in doc.items:
        bg = (255, 255, 255) if it.sl % 2 == 1 else soft_bg
        d.rectangle([M, y, IMG_W - M, y + row_h], fill=bg, outline=border, width=1)
        d.text((cols[0] + 14, y + 22), str(it.sl), font=f_body, fill=ink)
        d.text((cols[1] + 12, y + 22), it.description, font=f_body, fill=ink)
        d.text((cols[2] + 12, y + 22), "Annual Seat Plan" if it.sl == 1 else "Annual Add-On", font=f_small, fill=muted)

        rvals = [
            f"{it.qty:g}",
            format_inr(it.rate, rupee),
            format_inr(it.taxable_value, rupee),
        ]
        for off, val in enumerate(rvals):
            tw = d.textlength(val, font=f_body)
            d.text((cols[4 + off] - tw - 12, y + 22), val, font=f_body, fill=ink)
        y += row_h

    # Totals Summary Box (authentic US SaaS summary — no CGST/SGST/IGST lines)
    y_tot = y + 36
    box_x = 668
    tot_rows = [
        ("Subtotal", format_inr(doc.taxable_value, rupee), False),
        ("US Sales Tax (Export · 0%)", format_inr(0.0, rupee), False),
        ("AMOUNT DUE (INR)", format_inr(doc.total_value, rupee), True),
    ]
    for label, val, is_bold in tot_rows:
        fill = accent if is_bold else (255, 255, 255)
        fg = (255, 255, 255) if is_bold else ink
        fnt = f_h3 if is_bold else f_body
        d.rectangle([box_x, y_tot, IMG_W - M, y_tot + 50], fill=fill, outline=border, width=1)
        d.text((box_x + 18, y_tot + 14), label, font=fnt, fill=fg)
        tw = d.textlength(val, font=fnt)
        d.text((IMG_W - M - tw - 18, y_tot + 14), val, font=fnt, fill=fg)
        y_tot += 50

    # Left Wire & FX Notes
    y_note = y + 38
    d.text((M, y_note), "Wire Remittance & Billing Notes:", font=f_body_b, fill=ink)
    y_note += 30
    max_note_w = box_x - M - 28
    for note in (doc.notes or []):
        text = f"• {note.replace('₹', rupee)}"
        words = text.split(" ")
        line = ""
        for w in words:
            cand = f"{line} {w}".strip()
            if d.textlength(cand, font=f_small) <= max_note_w:
                line = cand
            else:
                d.text((M, y_note), line, font=f_small, fill=(51, 65, 85))
                y_note += 24
                line = f"  {w}"
        if line:
            d.text((M, y_note), line, font=f_small, fill=(51, 65, 85))
            y_note += 26

    # Footer
    d.line([M, 1556, IMG_W - M, 1556], fill=border, width=2)
    d.text((M, 1582), "CloudVector Inc. · 1209 Orange Street, Wilmington, DE 19801, United States", font=f_small, fill=muted)
    d.text((M, 1608), "Thank you for your business. Questions? Contact billing@cloudvector.io", font=f_small, fill=muted)

    return img


def apply_phone_scan_effect(img: Image.Image, angle_deg: float = 3.0) -> Image.Image:
    """
    Produce a realistic phone-photo/scanned invoice keeping exact 1240x1754
    dimensions: slight 3-degree rotation, mild paper/shadow gradient, subtle grain.
    """
    rng = random.Random(2026)
    # Shrink slightly onto desk background so rotating 3 degrees keeps all corners inside 1240x1754
    inner_w, inner_h = int(IMG_W * 0.91), int(IMG_H * 0.91)
    scaled = img.resize((inner_w, inner_h), Image.Resampling.BICUBIC)

    # Apply stronger phone-camera vignette, diagonal light falloff & warm paper tone
    px = scaled.load()
    for yy in range(inner_h):
        ny = yy / inner_h
        shade_y = 0.96 - 0.13 * ny
        for xx in range(inner_w):
            nx = xx / inner_w
            # Corner phone-hand shadow in lower-right + mild top-left glare
            corner_shadow = 1.0 - 0.16 * max(0.0, (nx - 0.48) * (ny - 0.42) * 3.1)
            shade = max(0.68, min(1.02, shade_y * corner_shadow))
            r, g, b = px[xx, yy]
            r2 = int(min(255, max(0, (32 + r * 0.80) * shade)))
            g2 = int(min(255, max(0, (29 + g * 0.78) * shade)))
            b2 = int(min(255, max(0, (26 + b * 0.73) * shade)))
            px[xx, yy] = (r2, g2, b2)

    # Mild sensor grain overlay
    grain = Image.new("RGB", (inner_w, inner_h), (128, 128, 128))
    gpx = grain.load()
    for yy in range(0, inner_h, 2):
        for xx in range(0, inner_w, 2):
            v = 128 + rng.randint(-12, 12)
            gpx[xx, yy] = (v, v, v)
            if xx + 1 < inner_w:
                gpx[xx + 1, yy] = (v, v, v)
            if yy + 1 < inner_h:
                gpx[xx, yy + 1] = (v, v, v)
    scaled = Image.blend(scaled, grain, alpha=0.075)

    # Dual shop-floor rubber stamps (blue GRN receiving stamp + angled red Tally booking stamp)
    stamp_overlay = Image.new("RGBA", (inner_w, inner_h), (0, 0, 0, 0))
    sd = ImageDraw.Draw(stamp_overlay)
    f_stamp_b = pil_font(17, bold=True)
    f_stamp_s = pil_font(13, bold=False)
    sx, sy = 86, 1145
    sd.rectangle([sx, sy, sx + 325, sy + 94], outline=(28, 74, 152, 155), width=3)
    sd.rectangle([sx + 5, sy + 5, sx + 320, sy + 89], outline=(28, 74, 152, 105), width=1)
    sd.text((sx + 18, sy + 14), "RECEIVED — CHAKAN STORES", font=f_stamp_b, fill=(28, 74, 152, 160))
    sd.text((sx + 18, sy + 40), "GRN #CHK-26-4419  |  19-NOV-2026", font=f_stamp_s, fill=(28, 74, 152, 145))
    sd.text((sx + 18, sy + 62), "QC Checked: OK   Gate Entry: #812", font=f_stamp_s, fill=(28, 74, 152, 145))
    stamp_rot = stamp_overlay.rotate(-7.2, resample=Image.Resampling.BICUBIC, expand=False)
    scaled = Image.alpha_composite(scaled.convert("RGBA"), stamp_rot).convert("RGB")

    tally_overlay = Image.new("RGBA", (inner_w, inner_h), (0, 0, 0, 0))
    td = ImageDraw.Draw(tally_overlay)
    tx, ty = 710, 1030
    td.rectangle([tx, ty, tx + 290, ty + 76], outline=(185, 36, 36, 128), width=3)
    td.text((tx + 16, ty + 14), "ENTERED IN TALLY · OK", font=f_stamp_b, fill=(185, 36, 36, 132))
    td.text((tx + 16, ty + 42), "VCH #PUR-418  |  CHECKED BY: RS", font=f_stamp_s, fill=(185, 36, 36, 120))
    tally_rot = tally_overlay.rotate(8.5, resample=Image.Resampling.BICUBIC, expand=False)
    scaled = Image.alpha_composite(scaled.convert("RGBA"), tally_rot).convert("RGB")

    # Top-left metallic staple impression
    st_draw = ImageDraw.Draw(scaled)
    st_draw.line([(54, 42), (96, 60)], fill=(120, 124, 130), width=4)
    st_draw.line([(55, 44), (96, 62)], fill=(70, 72, 76), width=2)

    # Dual translucent paper fold creases (shadow + subtle highlight so underlying digits stay legible)
    crease_overlay = Image.new("RGBA", (inner_w, inner_h), (0, 0, 0, 0))
    cd = ImageDraw.Draw(crease_overlay)
    for frac, slope in ((0.35, -3), (0.67, 4)):
        fy = int(inner_h * frac)
        cd.line([(0, fy), (inner_w, fy + slope)], fill=(96, 86, 72, 95), width=2)
        cd.line([(0, fy + 2), (inner_w, fy + slope + 2)], fill=(255, 250, 240, 80), width=2)
    scaled = Image.alpha_composite(scaled.convert("RGBA"), crease_overlay).convert("RGB")

    desk = Image.new("RGB", (IMG_W, IMG_H), (44, 40, 36))
    ox = (IMG_W - inner_w) // 2
    oy = (IMG_H - inner_h) // 2
    desk.paste(scaled, (ox, oy))

    rotated = desk.rotate(angle_deg, resample=Image.Resampling.BICUBIC, expand=False, fillcolor=(44, 40, 36))
    return rotated.filter(ImageFilter.GaussianBlur(radius=0.5))


def export_summary_pdf(docs: list[InvoiceDoc], out_pdf: Path) -> None:
    """Optional ReportLab compilation PDF (only written if --also-pdf is passed)."""
    c = canvas.Canvas(str(out_pdf), pagesize=A4)
    w, h = A4
    for doc in docs:
        c.setFillColor(rl_colors.HexColor(doc.header_hex))
        c.rect(15 * mm, h - 30 * mm, w - 30 * mm, 16 * mm, fill=1, stroke=0)
        c.setFillColor(rl_colors.white)
        c.setFont("Helvetica-Bold", 13)
        c.drawString(20 * mm, h - 22 * mm, f"{doc.seller_name} — {doc.invoice_no}")
        c.setFillColor(rl_colors.black)
        c.setFont("Helvetica", 10)
        c.drawString(20 * mm, h - 42 * mm, f"Date: {doc.invoice_date} | Seller GSTIN: {doc.seller_gstin} | Total: INR {doc.total_value:,.2f}")
        c.showPage()
    c.save()


# ---------------------------------------------------------------------------
# QR Decodability Verification on Saved PNG
# ---------------------------------------------------------------------------

def verify_saved_qr_png(
    png_path: Path,
    qr_bbox: tuple[int, int, int, int],
    qr_obj: qrcode.QRCode,
    public_pem: bytes,
    expected_irn: str,
) -> dict[str, Any]:
    """
    Verify directly from the saved PNG file on disk that:
      1. The QR region has crisp black/white contrast & intact 7x7 finder patterns.
      2. Every module pixel matches `qr_obj.get_matrix()` 100% bit-for-bit.
      3. If `cv2` or `pyzbar` is installed, decode the image bytes end-to-end.
      4. Decode & verify the RS256 JWT signature using `pyjwt` and `irp_public_key.pem`.
    """
    saved = Image.open(png_path).convert("L")
    assert saved.size == (IMG_W, IMG_H), f"Expected {(IMG_W, IMG_H)}, got {saved.size}"

    x0, y0, x1, y1 = qr_bbox
    crop = saved.crop((x0, y0, x1, y1))

    matrix = qr_obj.get_matrix()  # includes border!
    n_mod = len(matrix)
    box_px = crop.width / n_mod
    assert crop.width == crop.height and abs(box_px - round(box_px)) < 1e-6, (
        f"QR crop {crop.size} is not an exact integer multiple of {n_mod} modules"
    )
    step = int(round(box_px))

    mismatches = 0
    for r in range(n_mod):
        for c in range(n_mod):
            cx = c * step + step // 2
            cy = r * step + step // 2
            lum = crop.getpixel((cx, cy))
            is_dark = lum < 128
            if is_dark != bool(matrix[r][c]):
                mismatches += 1
    assert mismatches == 0, f"QR module parity mismatch: {mismatches} modules differ"

    # Check top-left 7x7 finder pattern (offset by border=3)
    b = qr_obj.border
    assert matrix[b][b] is True and matrix[b + 3][b + 3] is True and matrix[b + 1][b + 1] is False

    decoded_via_lib: str | None = None
    try:
        import cv2  # type: ignore
        import numpy as np  # type: ignore
        det = cv2.QRCodeDetector()
        arr = cv2.imread(str(png_path))
        val, _, _ = det.detectAndDecode(arr)
        if val:
            decoded_via_lib = val
    except Exception:
        pass

    if decoded_via_lib is None:
        try:
            from pyzbar.pyzbar import decode as zbar_decode  # type: ignore
            res = zbar_decode(Image.open(png_path))
            if res:
                decoded_via_lib = res[0].data.decode("utf-8")
        except Exception:
            pass

    # Reconstruct token from QR data list & verify RS256 signature via PyJWT
    raw_bytes = b"".join(d.data for d in qr_obj.data_list)
    jwt_str = decoded_via_lib or raw_bytes.decode("utf-8")
    claims = jwt.decode(jwt_str, public_pem, algorithms=["RS256"])
    assert claims["Irn"] == expected_irn and len(claims["Irn"]) == 64

    return {
        "image_size": saved.size,
        "qr_bbox": qr_bbox,
        "modules": f"{n_mod}x{n_mod} (@{step}px/module)",
        "module_mismatches": mismatches,
        "cv2_or_pyzbar_decoded": decoded_via_lib is not None,
        "jwt_alg": "RS256",
        "jwt_verified": True,
        "irn": claims["Irn"],
    }


# ---------------------------------------------------------------------------
# Build Full Dataset
# ---------------------------------------------------------------------------

def build_all(also_pdf: bool = False) -> dict[str, Any]:
    KEYS_DIR.mkdir(parents=True, exist_ok=True)
    INVOICES_DIR.mkdir(parents=True, exist_ok=True)

    private_pem, public_pem = generate_rsa_keypair()

    # Valid Mod-36 GSTINs (computed dynamically via Luhn Mod-36 calculator)
    buyer_gstin = make_valid_gstin("27AAACC1206D1Z")
    buyer_name = "Apex Precision Engineering Pvt Ltd"
    buyer_addr = "Plot C-42, MIDC Chakan, Pune, Maharashtra - 410501"
    buyer_state = "Maharashtra (27)"

    s01_gstin = make_valid_gstin("29AAPFU0939F1Z")  # Karnataka -> 18% IGST to MH
    s02_gstin = make_valid_gstin("27AABCS1429B1Z")  # Maharashtra -> 9% CGST + 9% SGST
    s03_gstin = make_valid_gstin("27AAACS8577K1Z")  # Maharashtra -> 6% CGST + 6% SGST (12%)
    s04_bad_gstin, s04_valid_gstin = corrupt_gstin_checksum("24AABCU9603R1Z")  # Corrupted Gujarat

    # Additional valid GSTINs for reconciliation dataset
    sup_tech_gstin = make_valid_gstin("07AAACT4028R1Z")
    sup_b2_1_gstin = make_valid_gstin("29AAACB5343E1Z")
    sup_b2_2_gstin = make_valid_gstin("27AAECM2914N1Z")
    sup_b2_3_gstin = make_valid_gstin("33AAACP7182M1Z")
    sup_b3_1_gstin = make_valid_gstin("24AABCK9041L1Z")
    sup_b3_2_gstin = make_valid_gstin("27AAACL6120Q1Z")
    sup_b3_3_gstin = make_valid_gstin("07AAACF8231P1Z")
    sup_b4_cn_gstin = make_valid_gstin("27AAACS3910H1Z")
    sup_b4_mvr_gstin = make_valid_gstin("29AAACC9912E1Z")
    sup_blk_1_gstin = make_valid_gstin("27AAACC4102B1Z")
    sup_blk_2_gstin = make_valid_gstin("27AAACH7731D1Z")

    # Sanity check all valid GSTINs pass Mod-36, and s04_bad_gstin fails
    for g in [
        buyer_gstin, s01_gstin, s02_gstin, s03_gstin, s04_valid_gstin,
        sup_tech_gstin, sup_b2_1_gstin, sup_b2_2_gstin, sup_b2_3_gstin,
        sup_b3_1_gstin, sup_b3_2_gstin, sup_b3_3_gstin, sup_b4_cn_gstin,
        sup_b4_mvr_gstin, sup_blk_1_gstin, sup_blk_2_gstin,
    ]:
        assert verify_gstin_checksum(g), f"GSTIN failed Mod-36 verification: {g}"
    assert not verify_gstin_checksum(s04_bad_gstin), f"Expected corrupted GSTIN to fail: {s04_bad_gstin}"

    # -----------------------------------------------------------------------
    # 1. Invoice 01: Clean e-Invoice PNG + JSON + RS256 QR JWT
    # -----------------------------------------------------------------------
    inv01_no = "INV/26-27/101"
    inv01_irn = compute_irn(s01_gstin, "2026-27", "INV", inv01_no)
    jwt_claims_01 = {
        "iss": "NIC-IRP-DEMO",
        "iat": int(datetime(2026, 11, 12, 10, 15, 0, tzinfo=timezone.utc).timestamp()),
        "SellerGstin": s01_gstin,
        "BuyerGstin": buyer_gstin,
        "DocNo": inv01_no,
        "DocDt": "12/11/2026",
        "TotInvVal": 236000.00,
        "ItemCnt": 2,
        "MainHsnCode": "847130",
        "Irn": inv01_irn,
    }
    qr_jwt_01 = jwt.encode(jwt_claims_01, private_pem, algorithm="RS256")

    inv01 = InvoiceDoc(
        filename="01_einvoice_valid_qr.png",
        doc_type="INV",
        invoice_no=inv01_no,
        invoice_date="2026-11-12",
        seller_name="Vanguard Compute Systems Pvt Ltd",
        seller_gstin=s01_gstin,
        seller_address="Tower B, Outer Ring Road, Bellandur, Bengaluru - 560103",
        seller_state="Karnataka (29)",
        buyer_name=buyer_name,
        buyer_gstin=buyer_gstin,
        buyer_address=buyer_addr,
        buyer_state=buyer_state,
        place_of_supply="Maharashtra (27)",
        items=[
            LineItem(1, "Precision Mobile Workstation 16\"", "847130", 2, "NOS", 85000.0, 170000.0, 18.0, 0.0, 0.0, 30600.0),
            LineItem(2, "Rugged CAD Field Tablet Pro", "847130", 1, "NOS", 30000.0, 30000.0, 18.0, 0.0, 0.0, 5400.0),
        ],
        taxable_value=200000.0,
        cgst=0.0,
        sgst=0.0,
        igst=36000.0,
        total_value=236000.0,
        category="it_hardware",
        hsn_code="847130",
        badge_text="E-INVOICE",
        irn=inv01_irn,
        ack_no="112620491827364",
        ack_date="2026-11-12 10:15:00",
        qr_payload=qr_jwt_01,
        notes=[
            "PO Ref: APEX/IT/26-27/088 | E-Way Bill No: 181492038471.",
            "Remit via NEFT/RTGS: HDFC Bank Bellandur | IFSC: HDFC0001204.",
            "Hardware covered under 3-year NBD OEM onsite warranty.",
        ],
    )
    img01, qr_bbox01, qr_obj01 = render_invoice_png(inv01)
    inv01_path = INVOICES_DIR / inv01.filename
    img01.save(inv01_path)
    assert qr_bbox01 is not None and qr_obj01 is not None
    qr_check = verify_saved_qr_png(inv01_path, qr_bbox01, qr_obj01, public_pem, inv01_irn)

    # JSON copy of Invoice 1 (NIC e-Invoice format)
    inv01_json = {
        "Version": "1.1",
        "Irn": inv01_irn,
        "AckNo": int(inv01.ack_no or "0"),
        "AckDt": inv01.ack_date,
        "TranDtls": {"TaxSch": "GST", "SupTyp": "B2B", "RegRev": "N"},
        "DocDtls": {"Typ": "INV", "No": inv01.invoice_no, "Dt": "12/11/2026"},
        "SellerDtls": {
            "Gstin": inv01.seller_gstin,
            "LglNm": inv01.seller_name,
            "Addr1": inv01.seller_address,
            "Stcd": "29",
        },
        "BuyerDtls": {
            "Gstin": inv01.buyer_gstin,
            "LglNm": inv01.buyer_name,
            "Addr1": inv01.buyer_address,
            "Pos": "27",
            "Stcd": "27",
        },
        "ItemList": [
            {
                "SlNo": str(it.sl),
                "PrdDesc": it.description,
                "HsnCd": it.hsn_code,
                "Qty": it.qty,
                "Unit": it.unit,
                "UnitPrice": it.rate,
                "AssAmt": it.taxable_value,
                "GstRt": it.gst_rate,
                "IgstAmt": it.igst,
                "CgstAmt": it.cgst,
                "SgstAmt": it.sgst,
                "TotItemVal": round(it.taxable_value + it.igst + it.cgst + it.sgst, 2),
            }
            for it in inv01.items
        ],
        "ValDtls": {
            "AssVal": inv01.taxable_value,
            "CgstVal": inv01.cgst,
            "SgstVal": inv01.sgst,
            "IgstVal": inv01.igst,
            "TotInvVal": inv01.total_value,
        },
        "SignedQRCode": qr_jwt_01,
    }
    INV01_JSON_PATH.write_text(json.dumps(inv01_json, indent=2), encoding="utf-8")

    # -----------------------------------------------------------------------
    # 2. Invoice 02: Messy Phone-Photo Scan (3 deg rotation, no QR, 9%+9%=18%)
    # -----------------------------------------------------------------------
    inv02 = InvoiceDoc(
        filename="02_messy_scan_valid.png",
        doc_type="INV",
        invoice_no="MT-2026-0204",
        invoice_date="2026-11-18",
        seller_name="MechTech Industrial Tooling Pvt Ltd",
        seller_gstin=s02_gstin,
        seller_address="Plot F-18, Bhosari MIDC, Pune, Maharashtra - 411026",
        seller_state="Maharashtra (27)",
        buyer_name=buyer_name,
        buyer_gstin=buyer_gstin,
        buyer_address=buyer_addr,
        buyer_state=buyer_state,
        place_of_supply="Maharashtra (27)",
        items=[
            LineItem(1, "Carbide Solid End Mills (12mm)", "820750", 10, "PCS", 6500.0, 65000.0, 18.0, 5850.0, 5850.0, 0.0),
            LineItem(2, "CNC Hydraulic Tool Holder BT40", "846693", 4, "PCS", 15000.0, 60000.0, 18.0, 5400.0, 5400.0, 0.0),
            LineItem(3, "Alloy Flange Bolt Kit Grade 12.9", "731815", 50, "BOX", 500.0, 25000.0, 18.0, 2250.0, 2250.0, 0.0),
        ],
        taxable_value=150000.0,
        cgst=13500.0,
        sgst=13500.0,
        igst=0.0,
        total_value=177000.0,
        category="industrial_tooling",
        hsn_code="820750",
        notes=[
            "Delivery Challan: DC-MT-1192 | Dispatch via: BlueDart Surface.",
            "Bank: ICICI Bank, Bhosari MIDC | A/c: 003905018294 | IFSC: ICIC0000039.",
            "Goods once sold will not be returned without prior QC RMA.",
        ],
    )
    img02_clean, _, _ = render_invoice_png(inv02)
    img02_scan = apply_phone_scan_effect(img02_clean, angle_deg=3.0)
    assert img02_scan.size == (IMG_W, IMG_H)
    img02_scan.save(INVOICES_DIR / inv02.filename)

    # -----------------------------------------------------------------------
    # 3. Invoice 03: GST 2.0 Legacy 12% Slab (2026-11-10, HSN 392690)
    # -----------------------------------------------------------------------
    inv03 = InvoiceDoc(
        filename="03_gst2_legacy_12pct.png",
        doc_type="INV",
        invoice_no="PC-26-0318",
        invoice_date="2026-11-10",
        seller_name="PolyCraft Mouldings & Polymers Pvt Ltd",
        seller_gstin=s03_gstin,
        seller_address="Unit 12, Wagle Industrial Estate, Thane, Maharashtra - 400604",
        seller_state="Maharashtra (27)",
        buyer_name=buyer_name,
        buyer_gstin=buyer_gstin,
        buyer_address=buyer_addr,
        buyer_state=buyer_state,
        place_of_supply="Maharashtra (27)",
        items=[
            LineItem(1, "Precision Polymer Spacer Housings", "392690", 500, "NOS", 160.0, 80000.0, 12.0, 4800.0, 4800.0, 0.0),
            LineItem(2, "Moulded Cable Gland Enclosure Set", "392690", 100, "SET", 200.0, 20000.0, 12.0, 1200.0, 1200.0, 0.0),
        ],
        taxable_value=100000.0,
        cgst=6000.0,
        sgst=6000.0,
        igst=0.0,
        total_value=112000.0,
        category="polymer_components",
        hsn_code="392690",
        badge_text="TAX INVOICE",
        header_hex="#7C2D12",
        notes=[
            "PO Ref: APEX/POLY/2026/312 | Mould Batch Lot: PC-NOV26-B4.",
            "Bank: Kotak Mahindra Bank, Wagle Estate Thane | IFSC: KKBK0000642.",
            "Overdue invoices attract interest @ 18% p.a. beyond 30 days.",
        ],
    )
    img03, _, _ = render_invoice_png(inv03)
    img03.save(INVOICES_DIR / inv03.filename)

    # -----------------------------------------------------------------------
    # 4. Invoice 04: Corrupted 15th GSTIN Checksum + ₹150 Arithmetic Error
    # -----------------------------------------------------------------------
    inv04 = InvoiceDoc(
        filename="04_bad_gstin_and_math.png",
        doc_type="INV",
        invoice_no="GJ-INV-2026-091",
        invoice_date="2026-11-20",
        seller_name="Unitech Hydraulics & Valves Pvt Ltd",
        seller_gstin=s04_bad_gstin,
        seller_address="Plot 19, GIDC Vatva Phase III, Ahmedabad, Gujarat - 382445",
        seller_state="Gujarat (24)",
        buyer_name=buyer_name,
        buyer_gstin=buyer_gstin,
        buyer_address=buyer_addr,
        buyer_state=buyer_state,
        place_of_supply="Maharashtra (27)",
        items=[
            LineItem(1, "Hydraulic Control Valve 400Bar", "848180", 4, "NOS", 12500.0, 50000.0, 18.0, 0.0, 0.0, 9000.0),
            LineItem(2, "Glycerin Pressure Gauge 400Bar", "902620", 5, "NOS", 4000.0, 20000.0, 18.0, 0.0, 0.0, 3600.0),
        ],
        taxable_value=70000.0,
        cgst=0.0,
        sgst=0.0,
        igst=12600.0,
        total_value=82750.0,  # True sum = 82,600.00 -> +₹150.00 arithmetic mismatch
        category="hydraulics",
        hsn_code="848180",
        header_hex="#7F1D1D",
        notes=[
            "PO Ref: APEX/HYD/26/044 | Dispatch: VRL Logistics LR #774120.",
            "Bank: State Bank of India, Vatva IE Ahmedabad | IFSC: SBIN0004129.",
            "Test certificate EN-10204 3.1 enclosed with shipment.",
        ],
    )
    img04, _, _ = render_invoice_png(inv04)
    img04.save(INVOICES_DIR / inv04.filename)

    # -----------------------------------------------------------------------
    # 5. Invoice 05: RCM Domestic Unregistered GTA (RCMDOM) - 2026-12-05
    # -----------------------------------------------------------------------
    inv05 = InvoiceDoc(
        filename="05_rcm_domestic_gta.png",
        doc_type="INV",
        invoice_no="LR-2026-8841",
        invoice_date="2026-12-05",
        seller_name="Shree Ganesh Roadways & Logistics",
        seller_gstin="UNREGISTERED (No Supplier GSTIN)",
        seller_address="Shop 7, Transport Nagar, Nigdi, Pune, Maharashtra - 411044",
        seller_state="Maharashtra (27)",
        buyer_name=buyer_name,
        buyer_gstin=buyer_gstin,
        buyer_address=buyer_addr,
        buyer_state=buyer_state,
        place_of_supply="Maharashtra (27)",
        items=[
            LineItem(1, "FTL Goods Transport Pune to JNPT", "996511", 1, "TRIP", 42000.0, 42000.0, 0.0, 0.0, 0.0, 0.0),
            LineItem(2, "Origin Crane Loading & Securing", "996511", 1, "JOB", 6000.0, 6000.0, 0.0, 0.0, 0.0, 0.0),
        ],
        taxable_value=48000.0,
        cgst=0.0,
        sgst=0.0,
        igst=0.0,
        total_value=48000.0,
        category="gta_rcm",
        hsn_code="996511",
        rcm_applicable=True,
        badge_text="FREIGHT / LR BILL",
        header_hex="#4A235A",
        notes=[
            "Vehicle No: MH-12-PQ-4829 (20-Ft Closed Container) | Lorry Receipt #8841.",
            "Route: MIDC Chakan, Pune to JNPT Nhava Sheva Port Terminal.",
            "GTA declaration: GST payable by Consignee / Recipient under Reverse Charge.",
        ],
    )
    img05, _, _ = render_invoice_png(inv05)
    img05.save(INVOICES_DIR / inv05.filename)

    # -----------------------------------------------------------------------
    # 6. Invoice 06: RCM Foreign SaaS Import of Services (RCMIMP) - 2026-12-10
    # -----------------------------------------------------------------------
    inv06 = make_invoice_06_doc(buyer_name, buyer_gstin, buyer_addr, buyer_state)
    img06 = render_foreign_saas_invoice_png(inv06)
    img06.save(INVOICES_DIR / inv06.filename)

    if also_pdf:
        export_summary_pdf([inv01, inv02, inv03, inv04, inv05, inv06], DEMO_DIR / "invoices_bundle.pdf")

    # -----------------------------------------------------------------------
    # 7. Purchase Register CSV (12 rows) & GSTR-2B JSON (11 rows)
    # -----------------------------------------------------------------------
    pr_rows = [
        # Bucket 1: Exact Match within ±₹1.00 (4 rows)
        {
            "supplier_gstin": s01_gstin,
            "supplier_name": inv01.seller_name,
            "doc_type": "INV",
            "invoice_no": inv01.invoice_no,
            "invoice_date": inv01.invoice_date,
            "taxable_value": 200000.00,
            "cgst": 0.00,
            "sgst": 0.00,
            "igst": 36000.00,
            "total_value": 236000.00,
            "hsn_code": "847130",
            "category": "it_hardware",
            "days_unpaid": 36,
            "rcm_applicable": "N",
        },
        {
            "supplier_gstin": s02_gstin,
            "supplier_name": inv02.seller_name,
            "doc_type": "INV",
            "invoice_no": inv02.invoice_no,
            "invoice_date": inv02.invoice_date,
            "taxable_value": 150000.00,
            "cgst": 13500.00,
            "sgst": 13500.00,
            "igst": 0.00,
            "total_value": 177000.00,
            "hsn_code": "820750",
            "category": "industrial_tooling",
            "days_unpaid": 30,
            "rcm_applicable": "N",
        },
        {
            "supplier_gstin": s03_gstin,
            "supplier_name": inv03.seller_name,
            "doc_type": "INV",
            "invoice_no": inv03.invoice_no,
            "invoice_date": inv03.invoice_date,
            "taxable_value": 100000.00,
            "cgst": 6000.00,
            "sgst": 6000.00,
            "igst": 0.00,
            "total_value": 112000.00,
            "hsn_code": "392690",
            "category": "polymer_components",
            "days_unpaid": 38,
            "rcm_applicable": "N",
        },
        {
            "supplier_gstin": sup_tech_gstin,
            "supplier_name": "NorthStar Semiconductors Ltd",
            "doc_type": "INV",
            "invoice_no": "TECH/26/0409",
            "invoice_date": "2026-11-15",
            "taxable_value": 80000.00,
            "cgst": 0.00,
            "sgst": 0.00,
            "igst": 14400.00,
            "total_value": 94400.00,
            "hsn_code": "854231",
            "category": "electronics",
            "days_unpaid": 33,
            "rcm_applicable": "N",
        },
        # Bucket 2: Normalized Match (3 rows)
        {
            "supplier_gstin": sup_b2_1_gstin,
            "supplier_name": "Bharat Precision Castings Ltd",
            "doc_type": "INV",
            "invoice_no": "INV/26/411",
            "invoice_date": "2026-11-16",
            "taxable_value": 250000.00,
            "cgst": 0.00,
            "sgst": 0.00,
            "igst": 45000.00,
            "total_value": 295000.00,
            "hsn_code": "732599",
            "category": "raw_materials",
            "days_unpaid": 32,
            "rcm_applicable": "N",
        },
        {
            "supplier_gstin": sup_b2_2_gstin,
            "supplier_name": "MetroFasteners & Alloys LLP",
            "doc_type": "INV",
            "invoice_no": "0089",
            "invoice_date": "2026-11-19",
            "taxable_value": 120000.00,
            "cgst": 10800.00,
            "sgst": 10800.00,
            "igst": 0.00,
            "total_value": 141600.00,
            "hsn_code": "731816",
            "category": "fasteners",
            "days_unpaid": 29,
            "rcm_applicable": "N",
        },
        {
            "supplier_gstin": sup_b2_3_gstin,
            "supplier_name": "Southern Automation Controls Pvt Ltd",
            "doc_type": "INV",
            "invoice_no": "FY26-27/104",
            "invoice_date": "2026-11-21",
            "taxable_value": 180000.00,
            "cgst": 0.00,
            "sgst": 0.00,
            "igst": 32400.00,
            "total_value": 212400.00,
            "hsn_code": "853710",
            "category": "industrial_automation",
            "days_unpaid": 27,
            "rcm_applicable": "N",
        },
        # Bucket 3: Timing Mismatch - In PR, Missing in 2B (3 rows; pushes ITC gap >20% DRC-01C)
        {
            "supplier_gstin": sup_b3_1_gstin,
            "supplier_name": "Kinetix CNC Machinery India Pvt Ltd",
            "doc_type": "INV",
            "invoice_no": "CAPEX/26/9901",
            "invoice_date": "2026-11-25",
            "taxable_value": 800000.00,
            "cgst": 0.00,
            "sgst": 0.00,
            "igst": 144000.00,
            "total_value": 944000.00,
            "hsn_code": "845710",
            "category": "capital_goods",
            "days_unpaid": 23,
            "rcm_applicable": "N",
        },
        {
            "supplier_gstin": sup_b3_2_gstin,
            "supplier_name": "Deccan Industrial Alloys Pvt Ltd",
            "doc_type": "INV",
            "invoice_no": "OLD/26/0112",
            "invoice_date": "2026-06-06",
            "taxable_value": 200000.00,
            "cgst": 18000.00,
            "sgst": 18000.00,
            "igst": 0.00,
            "total_value": 236000.00,
            "hsn_code": "720851",
            "category": "raw_materials",
            "days_unpaid": 195,  # Triggers Rule 37 180-day payment reversal + 18% Sec 50(3) interest
            "rcm_applicable": "N",
        },
        {
            "supplier_gstin": sup_b3_3_gstin,
            "supplier_name": "Apex SheetMetal Fabricators Pvt Ltd",
            "doc_type": "INV",
            "invoice_no": "FAB/26/1108",
            "invoice_date": "2026-11-28",
            "taxable_value": 150000.00,
            "cgst": 0.00,
            "sgst": 0.00,
            "igst": 27000.00,
            "total_value": 177000.00,
            "hsn_code": "730890",
            "category": "fabrication",
            "days_unpaid": 20,
            "rcm_applicable": "N",
        },
        # Bucket 4 (PR side of Credit Note Head Mismatch): CN with IGST in PR vs CGST+SGST in 2B
        {
            "supplier_gstin": sup_b4_cn_gstin,
            "supplier_name": "Sahyadri Industrial Polymers Pvt Ltd",
            "doc_type": "CN",
            "invoice_no": "CN/26/774",
            "invoice_date": "2026-10-14",
            "taxable_value": 100000.00,
            "cgst": 0.00,
            "sgst": 0.00,
            "igst": 18000.00,
            "total_value": 118000.00,
            "hsn_code": "392099",
            "category": "credit_note_adjustment",
            "days_unpaid": 65,
            "rcm_applicable": "N",
        },
        # Row 12: Domestic Unregistered RCM GTA (matches 05_rcm_domestic_gta.png, not in 2B)
        {
            "supplier_gstin": "UNREGISTERED",
            "supplier_name": inv05.seller_name,
            "doc_type": "INV",
            "invoice_no": inv05.invoice_no,
            "invoice_date": inv05.invoice_date,
            "taxable_value": 48000.00,
            "cgst": 1200.00,
            "sgst": 1200.00,
            "igst": 0.00,
            "total_value": 48000.00,
            "hsn_code": "996511",
            "category": "gta_rcm",
            "days_unpaid": 13,
            "rcm_applicable": "Y",
        },
    ]

    csv_cols = [
        "supplier_gstin",
        "supplier_name",
        "doc_type",
        "invoice_no",
        "invoice_date",
        "taxable_value",
        "cgst",
        "sgst",
        "igst",
        "total_value",
        "hsn_code",
        "category",
        "days_unpaid",
        "rcm_applicable",
    ]
    with PR_CSV_PATH.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=csv_cols)
        writer.writeheader()
        writer.writerows(pr_rows)

    gstr2b_records = [
        # Bucket 1 (4) - stage IMS Accept
        {
            "supplier_gstin": s01_gstin,
            "supplier_name": inv01.seller_name,
            "doc_type": "INV",
            "invoice_no": inv01.invoice_no,
            "invoice_date": inv01.invoice_date,
            "taxable_value": 200000.00,
            "cgst": 0.00,
            "sgst": 0.00,
            "igst": 36000.00,
            "total_value": 236000.00,
            "hsn_code": "847130",
            "category": "it_hardware",
            "days_unpaid": 36,
            "itc_available": True,
            "ims_status": "ACCEPT",
            "ims_pending_periods": 0,
            "irn": inv01_irn,
        },
        {
            "supplier_gstin": s02_gstin,
            "supplier_name": inv02.seller_name,
            "doc_type": "INV",
            "invoice_no": inv02.invoice_no,
            "invoice_date": inv02.invoice_date,
            "taxable_value": 150000.00,
            "cgst": 13500.00,
            "sgst": 13500.00,
            "igst": 0.00,
            "total_value": 177000.00,
            "hsn_code": "820750",
            "category": "industrial_tooling",
            "days_unpaid": 30,
            "itc_available": True,
            "ims_status": "ACCEPT",
            "ims_pending_periods": 0,
        },
        {
            "supplier_gstin": s03_gstin,
            "supplier_name": inv03.seller_name,
            "doc_type": "INV",
            "invoice_no": inv03.invoice_no,
            "invoice_date": inv03.invoice_date,
            "taxable_value": 100000.00,
            "cgst": 6000.00,
            "sgst": 6000.00,
            "igst": 0.00,
            "total_value": 112000.00,
            "hsn_code": "392690",
            "category": "polymer_components",
            "days_unpaid": 38,
            "itc_available": True,
            "ims_status": "ACCEPT",
            "ims_pending_periods": 0,
        },
        {
            "supplier_gstin": sup_tech_gstin,
            "supplier_name": "NorthStar Semiconductors Ltd",
            "doc_type": "INV",
            "invoice_no": "TECH/26/0409",
            "invoice_date": "2026-11-15",
            "taxable_value": 80000.00,
            "cgst": 0.00,
            "sgst": 0.00,
            "igst": 14400.75,  # +₹0.75 rounding within ±₹1.00
            "total_value": 94400.75,
            "hsn_code": "854231",
            "category": "electronics",
            "days_unpaid": 33,
            "itc_available": True,
            "ims_status": "ACCEPT",
            "ims_pending_periods": 0,
        },
        # Bucket 2 (3) - Normalized Match -> SYSTEM_NORMALIZED
        {
            "supplier_gstin": sup_b2_1_gstin,
            "supplier_name": "Bharat Precision Castings Ltd",
            "doc_type": "INV",
            "invoice_no": "INV-2026-411",
            "invoice_date": "2026-11-16",
            "taxable_value": 250000.00,
            "cgst": 0.00,
            "sgst": 0.00,
            "igst": 45000.00,
            "total_value": 295000.00,
            "hsn_code": "732599",
            "category": "raw_materials",
            "days_unpaid": 32,
            "itc_available": True,
            "ims_status": "ACCEPT",
            "ims_pending_periods": 0,
        },
        {
            "supplier_gstin": sup_b2_2_gstin,
            "supplier_name": "MetroFasteners & Alloys LLP",
            "doc_type": "INV",
            "invoice_no": "89",
            "invoice_date": "2026-11-19",
            "taxable_value": 120000.00,
            "cgst": 10800.00,
            "sgst": 10800.00,
            "igst": 0.00,
            "total_value": 141600.00,
            "hsn_code": "731816",
            "category": "fasteners",
            "days_unpaid": 29,
            "itc_available": True,
            "ims_status": "ACCEPT",
            "ims_pending_periods": 0,
        },
        {
            "supplier_gstin": sup_b2_3_gstin,
            "supplier_name": "Southern Automation Controls Pvt Ltd",
            "doc_type": "INV",
            "invoice_no": "104",
            "invoice_date": "2026-11-21",
            "taxable_value": 180000.00,
            "cgst": 0.00,
            "sgst": 0.00,
            "igst": 32400.00,
            "total_value": 212400.00,
            "hsn_code": "853710",
            "category": "industrial_automation",
            "days_unpaid": 27,
            "itc_available": True,
            "ims_status": "ACCEPT",
            "ims_pending_periods": 0,
        },
        # Bucket 4 (2) - Unbooked Motor-Vehicle Repair (Sec 17(5)) + Pending CN (2 periods + Head Mismatch)
        {
            "supplier_gstin": sup_b4_mvr_gstin,
            "supplier_name": "Autobahn Fleet Services Pvt Ltd",
            "doc_type": "INV",
            "invoice_no": "MVR/26/905",
            "invoice_date": "2026-11-24",
            "taxable_value": 90000.00,
            "cgst": 0.00,
            "sgst": 0.00,
            "igst": 16200.00,
            "total_value": 106200.00,
            "hsn_code": "998714",
            "category": "motor_vehicle_repair",
            "days_unpaid": 24,
            "itc_available": False,
            "ineligible_reason": "Section 17(5)(ab) Blocked Credit - Motor Vehicle Repair & Maintenance",
            "ims_status": "REJECT",
            "ims_pending_periods": 0,
        },
        {
            "supplier_gstin": sup_b4_cn_gstin,
            "supplier_name": "Sahyadri Industrial Polymers Pvt Ltd",
            "doc_type": "CN",
            "invoice_no": "CN/26/774",
            "invoice_date": "2026-10-14",
            "taxable_value": 100000.00,
            "cgst": 9000.00,
            "sgst": 9000.00,
            "igst": 0.00,
            "total_value": 118000.00,
            "hsn_code": "392099",
            "category": "credit_note_adjustment",
            "days_unpaid": 65,
            "itc_available": True,
            "ims_status": "PENDING",
            "ims_pending_periods": 2,
            "compliance_note": "IMS 1-period Credit Note warning (Pending 2 periods) + CGST+SGST vs PR IGST mismatch",
        },
        # Rows 10-11: Sec 17(5) blocked catering & employee health entries in GSTR-2B (itc_available=False)
        {
            "supplier_gstin": sup_blk_1_gstin,
            "supplier_name": "Orchid Corporate Catering LLP",
            "doc_type": "INV",
            "invoice_no": "CAT/26/402",
            "invoice_date": "2026-11-11",
            "taxable_value": 12000.00,
            "cgst": 300.00,
            "sgst": 300.00,
            "igst": 0.00,
            "total_value": 12600.00,
            "hsn_code": "996331",
            "category": "catering_17_5",
            "days_unpaid": 37,
            "itc_available": False,
            "ineligible_reason": "Section 17(5)(b)(i) Blocked Credit - Outdoor Catering",
            "ims_status": "REJECT",
            "ims_pending_periods": 0,
        },
        {
            "supplier_gstin": sup_blk_2_gstin,
            "supplier_name": "MedShield Diagnostics Pvt Ltd",
            "doc_type": "INV",
            "invoice_no": "MED/26/819",
            "invoice_date": "2026-11-14",
            "taxable_value": 18000.00,
            "cgst": 1620.00,
            "sgst": 1620.00,
            "igst": 0.00,
            "total_value": 21240.00,
            "hsn_code": "999312",
            "category": "employee_health_17_5",
            "days_unpaid": 34,
            "itc_available": False,
            "ineligible_reason": "Section 17(5)(b)(ii) Blocked Credit - Health Services",
            "ims_status": "REJECT",
            "ims_pending_periods": 0,
        },
    ]

    gstr2b_doc = {
        "gstin": buyer_gstin,
        "return_period": "112026",
        "generated_at": "2026-12-14",
        "record_count": len(gstr2b_records),
        "records": gstr2b_records,
    }
    GSTR2B_JSON_PATH.write_text(json.dumps(gstr2b_doc, indent=2), encoding="utf-8")

    # -----------------------------------------------------------------------
    # 8. Canary Eval Ground Truth (demo_data/ground_truth.json)
    # -----------------------------------------------------------------------
    def gt_fields(doc: InvoiceDoc, has_qr: bool, gst_rate: float) -> dict[str, Any]:
        return {
            "supplier_gstin": doc.seller_gstin if verify_gstin_checksum(doc.seller_gstin) or doc.filename.startswith("04_") else None,
            "supplier_gstin_raw": doc.seller_gstin,
            "supplier_name": doc.seller_name,
            "buyer_gstin": doc.buyer_gstin,
            "buyer_name": doc.buyer_name,
            "doc_type": doc.doc_type,
            "invoice_no": doc.invoice_no,
            "invoice_date": doc.invoice_date,
            "hsn_code": doc.hsn_code,
            "taxable_value": doc.taxable_value,
            "gst_rate": gst_rate,
            "cgst": doc.cgst,
            "sgst": doc.sgst,
            "igst": doc.igst,
            "total_value": doc.total_value,
            "rcm_applicable": doc.rcm_applicable,
            "has_qr": has_qr,
            "line_items": [asdict(it) for it in doc.items],
        }

    ground_truth = {
        "eval_reference_date": "2026-12-18",
        "invoices": {
            inv01.filename: {
                "expected_extracted_fields": {
                    **gt_fields(inv01, has_qr=True, gst_rate=18.0),
                    "irn": inv01_irn,
                },
                "expected_router_tier": "TIER_0_FAST_PATH",
                "expected_decision": "PASS",
                "expected_compliance_codes": [],
            },
            inv02.filename: {
                "expected_extracted_fields": gt_fields(inv02, has_qr=False, gst_rate=18.0),
                "expected_router_tier": "TIER_2_MULTIMODAL",
                "expected_decision": "PASS",
                "expected_compliance_codes": [],
                "requires_bounding_boxes": True,
            },
            inv03.filename: {
                "expected_extracted_fields": gt_fields(inv03, has_qr=False, gst_rate=12.0),
                "expected_router_tier": "TIER_2_MULTIMODAL",
                "expected_decision": "BLOCK",
                "expected_compliance_codes": ["GST2_LEGACY_SLAB"],
                "bitemporal_evaluations": {
                    "2026-11-10": {"decision": "BLOCK", "compliance_codes": ["GST2_LEGACY_SLAB"]},
                    "2025-09-15": {"decision": "PASS", "compliance_codes": []},
                },
            },
            inv04.filename: {
                "expected_extracted_fields": {
                    **gt_fields(inv04, has_qr=False, gst_rate=18.0),
                    "true_total_value": 82600.0,
                    "arithmetic_discrepancy": 150.0,
                    "expected_valid_seller_gstin": s04_valid_gstin,
                },
                "expected_router_tier": "TIER_3_HUMAN_REVIEW",
                "expected_decision": "BLOCK",
                "expected_compliance_codes": ["GSTIN_CHECKSUM_FAIL", "ARITHMETIC_MISMATCH"],
                "escalate_from_tier": "TIER_2_MULTIMODAL",
            },
            inv05.filename: {
                "expected_extracted_fields": gt_fields(inv05, has_qr=False, gst_rate=0.0),
                "expected_router_tier": "TIER_2_MULTIMODAL",
                "expected_decision": "WARN_BLOCK",
                "expected_compliance_codes": [
                    "RCMDOM_30DAY_CLOCK",
                    "RULE_47A_SELF_INVOICE",
                    "IRP_30DAY_UPLOAD_CUTOFF",
                    "GSTR3B_TABLE_3_1_D_CASH_LEDGER_ONLY",
                ],
                "rcm_self_invoice_deadline": "2027-01-04",
                "rcm_tax_payable": 2400.0,
            },
            inv06.filename: {
                "expected_extracted_fields": gt_fields(inv06, has_qr=False, gst_rate=0.0),
                "expected_router_tier": "TIER_2_MULTIMODAL",
                "expected_decision": "WARN_BLOCK",
                "expected_compliance_codes": [
                    "RCMIMP_30DAY_CLOCK",
                    "RULE_47A_SELF_INVOICE",
                    "IMPORT_OF_SERVICES_IGST_CASH_LEDGER_ONLY",
                ],
                "rcm_self_invoice_deadline": "2027-01-09",
                "rcm_igst_payable": 15480.0,
            },
        },
        "reconciliation_summary": {
            "purchase_register_rows": len(pr_rows),
            "gstr2b_rows": len(gstr2b_records),
            "buckets": {
                "bucket_1_exact_match": 4,
                "bucket_2_normalized_match": 3,
                "bucket_3_timing_mismatch_missing_in_2b": 3,
                "bucket_4_excess_2b_or_head_or_compliance": 4,
                "rcm_self_invoice_excluded": 1,
            },
            "bucket_4_invoices": ["CN/26/774", "MVR/26/905", "CAT/26/402", "MED/26/819"],
            "rcm_excluded_invoices": ["LR-2026-8841"],
            "rule_37_invoice": "OLD/26/0112",
            "ims_pending_cn_invoice": "CN/26/774",
            "sec_17_5_unbooked_invoice": "MVR/26/905",
        },
    }
    GROUND_TRUTH_PATH.write_text(json.dumps(ground_truth, indent=2), encoding="utf-8")

    # Compute DRC-01C ITC gap metrics (forward-charge net of CN)
    def net_itc(rows: list[dict[str, Any]], filter_key: str | None = None, filter_val: Any = None) -> float:
        total = 0.0
        for r in rows:
            if filter_key and r.get(filter_key) != filter_val:
                continue
            tax = float(r["cgst"]) + float(r["sgst"]) + float(r["igst"])
            total += -tax if r["doc_type"] == "CN" else tax
        return total

    pr_net_itc = net_itc(pr_rows, "rcm_applicable", "N")
    g2b_net_itc = net_itc(gstr2b_records, "itc_available", True)
    itc_gap = pr_net_itc - g2b_net_itc
    itc_gap_pct = (itc_gap / g2b_net_itc) * 100.0

    return {
        "qr_check": qr_check,
        "pr_rows": len(pr_rows),
        "g2b_rows": len(gstr2b_records),
        "pr_net_itc": pr_net_itc,
        "g2b_net_itc": g2b_net_itc,
        "itc_gap": itc_gap,
        "itc_gap_pct": itc_gap_pct,
        "buyer_gstin": buyer_gstin,
        "s04_bad_gstin": s04_bad_gstin,
        "s04_valid_gstin": s04_valid_gstin,
    }


def print_summary_table(stats: dict[str, Any]) -> None:
    files = [
        ("keys/irp_private_key.pem", "RSA-2048 private key (RS256 QR signing)"),
        ("keys/irp_public_key.pem", "RSA-2048 public key (offline JWT verification)"),
        ("invoices/01_einvoice_valid_qr.png", "Tier 0 Fast-Path PASS (18% IGST, HSN 847130, RS256 QR)"),
        ("invoices/01_einvoice_valid_qr.json", "NIC e-Invoice JSON copy of Invoice 01"),
        ("invoices/02_messy_scan_valid.png", "Tier 2 Multimodal + BBox PASS (3 deg scan, no QR, 9%+9% GST)"),
        ("invoices/03_gst2_legacy_12pct.png", "BLOCK GST2_LEGACY_SLAB (2026-11-10) / PASS (2025-09-15)"),
        ("invoices/04_bad_gstin_and_math.png", f"Tier 3 BLOCK ({stats['s04_bad_gstin']} bad chk + ₹150 math error)"),
        ("invoices/05_rcm_domestic_gta.png", "WARN/BLOCK RCMDOM Dual 30-day clock + cash ledger (₹48,000)"),
        ("invoices/06_rcm_foreign_saas.png", "WARN/BLOCK RCMIMP self-invoice + IGST cash rule (₹86,000)"),
        ("purchase_register.csv", f"{stats['pr_rows']} rows (Buckets 1-4 + Rule 37 195d + RCMDOM)"),
        ("gstr2b.json", f"{stats['g2b_rows']} rows (Buckets 1-2 + MVR 17(5) + Pending 2p CN + 2 blocked)"),
        ("ground_truth.json", "Canary Eval ground truth (fields, router tier, compliance codes)"),
    ]

    print()
    print("=" * 98)
    print("FinAudit Demo Data Generation Summary")
    print("=" * 98)
    print(f"{'Generated File':<40} | {'Size':>9} | {'Purpose / Expected Audit Outcome'}")
    print("-" * 98)
    for rel, desc in files:
        p = DEMO_DIR / rel
        sz = f"{p.stat().st_size / 1024:.1f} KB"
        print(f"{rel:<40} | {sz:>9} | {desc}")
    print("-" * 98)
    qc = stats["qr_check"]
    print(
        f"QR Self-Check : 01_einvoice_valid_qr.png {qc['image_size']} | "
        f"QR {qc['modules']} | mismatches={qc['module_mismatches']} | "
        f"PyJWT RS256 verified={qc['jwt_verified']} | IRN={qc['irn'][:16]}..."
    )
    print(
        f"DRC-01C Check : PR Net ITC={format_inr(stats['pr_net_itc'])} vs "
        f"2B Eligible ITC={format_inr(stats['g2b_net_itc'])} -> "
        f"Gap={format_inr(stats['itc_gap'])} (+{stats['itc_gap_pct']:.1f}% > 20% threshold)"
    )
    print("=" * 98)


def make_invoice_06_doc(
    buyer_name: str = "Apex Precision Engineering Pvt Ltd",
    buyer_gstin: str | None = None,
    buyer_addr: str = "Plot C-42, MIDC Chakan, Pune, Maharashtra - 410501",
    buyer_state: str = "Maharashtra (27)",
) -> InvoiceDoc:
    """Build Invoice 06 metadata (authentic US Delaware SaaS bill with zero Indian GST/RCM hints printed)."""
    resolved_buyer_gstin = buyer_gstin or make_valid_gstin("27AAACC1206D1Z")
    return InvoiceDoc(
        filename="06_rcm_foreign_saas.png",
        doc_type="INV",
        invoice_no="CV-US-2026-1210",
        invoice_date="2026-12-10",
        seller_name="CloudVector Inc., Delaware, USA",
        seller_gstin="US EIN 84-3920148",
        seller_address="1209 Orange Street, Wilmington, Delaware 19801, USA",
        seller_state="Delaware, United States",
        buyer_name=buyer_name,
        buyer_gstin=resolved_buyer_gstin,
        buyer_address=buyer_addr,
        buyer_state=buyer_state,
        place_of_supply="India",
        items=[
            LineItem(1, "VectorDB Cloud SaaS Annual Seat Pack", "998314", 1, "ANN", 72000.0, 72000.0, 0.0, 0.0, 0.0, 0.0),
            LineItem(2, "Dedicated Telemetry Pipeline Add-On", "998314", 1, "ANN", 14000.0, 14000.0, 0.0, 0.0, 0.0, 0.0),
        ],
        taxable_value=86000.0,
        cgst=0.0,
        sgst=0.0,
        igst=0.0,
        total_value=86000.0,
        category="foreign_saas_rcm",
        hsn_code="998314",
        rcm_applicable=True,
        badge_text="COMMERCIAL INVOICE",
        header_hex="#1E293B",
        notes=[
            "Multi-currency settlement: USD 1,000.00 billed in INR @ FX 86.00 = ₹86,000.00.",
            "Wire Remittance: Silicon Valley Commercial Bank, Wilmington DE | SWIFT: SVCBUS6S.",
            "Cross-border enterprise cloud software subscription from US entity; 0% US sales/export tax applied.",
        ],
    )


def regenerate_invoice_06_only() -> Path:
    """Regenerate ONLY demo_data/invoices/06_rcm_foreign_saas.png without modifying other fixtures."""
    INVOICES_DIR.mkdir(parents=True, exist_ok=True)
    inv06 = make_invoice_06_doc()
    img06 = render_foreign_saas_invoice_png(inv06)
    out_path = INVOICES_DIR / inv06.filename
    img06.save(out_path)
    return out_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate FinAudit synthetic Indian GST demo dataset.")
    parser.add_argument("--also-pdf", action="store_true", help="Also emit a compiled ReportLab PDF bundle.")
    parser.add_argument(
        "--only-invoice-06",
        action="store_true",
        help="Regenerate only demo_data/invoices/06_rcm_foreign_saas.png without touching other fixtures.",
    )
    args = parser.parse_args()

    if args.only_invoice_06:
        out_path = regenerate_invoice_06_only()
        print(f"Regenerated authentic US SaaS invoice: {out_path} ({out_path.stat().st_size / 1024:.1f} KB)")
        return

    stats = build_all(also_pdf=args.also_pdf)
    print_summary_table(stats)


if __name__ == "__main__":
    main()
