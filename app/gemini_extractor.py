"""Gemini 4 multimodal invoice perception + normalized bounding box extractor.

Uses `google-genai` Interactions API with structured JSON output (`GEMINI_EXTRACTION_MODEL`,
defaulting to `gemini-helium`). Never auto-corrects printed typos or arithmetic errors.
"""

from __future__ import annotations

import base64
import mimetypes
import random
import time
from typing import Optional

from google import genai

from app.config import (
    GEMINI_API_KEY,
    GEMINI_EXTRACTION_MODEL,
    GEMINI_EXTRACTION_THINKING_LEVEL,
)
from app.models import InvoiceExtraction
from app.verifier import render_pdf_page1_png

EXTRACTION_PROMPT = """You are a forensic Indian GST invoice perception engine.
Extract all structured fields and normalized 2D bounding boxes from the invoice image or PDF document.

CRITICAL ACCURACY RULES (DO NOT VIOLATE):
0. DOCUMENT VALIDITY GATE: Set `is_tax_invoice` to `false` and populate `document_rejection_reason`
   whenever the image/PDF is NOT an actual tax/commercial invoice, credit/debit note, bill of supply,
   or transport consignment note / lorry receipt (bilty). Examples to reject: random photos, logos or
   mascots, memes, blank pages, quotations, proforma estimates, purchase orders, or screenshots without
   billing line items/amounts.
1. TRANSCRIBE VERBATIM: NEVER auto-correct a corrupted GSTIN check digit, typo, or arithmetic error!
   Copy the exact supplier GSTIN, buyer GSTIN, taxable value, CGST, SGST, IGST, and Grand Total EXACTLY
   as printed on the invoice. Downstream deterministic Python code will audit checksums and math.
2. UNREGISTERED / FOREIGN SUPPLIERS: If no 15-character Indian GSTIN is printed (for example,
   "UNREGISTERED", blank, or a foreign vendor such as a USA/Delaware SaaS company):
   - Set `supplier_gstin` to `null`.
   - Put the exact printed text (or foreign supplier note) in `supplier_gstin_raw`.
   - Set `supplier_country` to `"US"` (or appropriate ISO-2 code) for foreign suppliers, else `"IN"`.
   - Set `rcm_applicable` to `true` if Reverse Charge / Unregistered GTA / Import of Services applies.
3. DATES: Normalize `invoice_date` to ISO `YYYY-MM-DD`.
4. NUMBERS: Output plain numeric floats (no ₹ symbol, no commas). Ensure `cgst`, `sgst`, `igst` are 0.0 if absent.
5. BOUNDING BOXES (`bounding_boxes`): Provide tight `[ymin, xmin, ymax, xmax]` coordinates scaled
   to `[0, 1000]` (relative to image height & width) for each visible key field:
   - `supplier_gstin` (box around the Supplier GSTIN text or UNREGISTERED / Foreign label)
   - `supplier_name`
   - `invoice_no`
   - `invoice_date`
   - `hsn_code` (primary HSN/SAC code cell)
   - `taxable_value`
   - `gst_rate` (GST rate percentage such as 12%, 18%, 0%)
   - `cgst_sgst_igst` (tax amount block)
   - `total_value` (Grand Total / Total Invoice Value)
   Set `box_2d` strictly as 4 integers `[ymin, xmin, ymax, xmax]` in `0..1000`.
6. LINE ITEMS: Extract every line item row with exact printed values.
7. CONTACT & REMITTANCE PII: Verbatim extract `supplier_pan`, `supplier_email`, `supplier_phone`,
   `bank_account`, `bank_ifsc`, and `upi_id` whenever printed on the invoice (else `null`) so our
   DPDP PII Shield can mask real personal/remittance fields before downstream reasoning.
"""


def _guess_mime_type(filename: str, fallback: str = "image/png") -> str:
    guessed, _ = mimetypes.guess_type(filename)
    if guessed in ("image/png", "image/jpeg", "image/webp", "application/pdf"):
        return guessed
    return fallback


def _get_client(api_key: Optional[str] = None) -> genai.Client:
    key = (api_key or GEMINI_API_KEY).strip()
    if not key:
        raise RuntimeError(
            "GEMINI_API_KEY is not configured. Add it to .env or export GEMINI_API_KEY before running multimodal extraction."
        )
    return genai.Client(api_key=key)


def _extract_tokens(interaction: object) -> int:
    usage = getattr(interaction, "usage", None)
    if usage is None:
        return 0
    total = getattr(usage, "total_tokens", None)
    if isinstance(total, (int, float)):
        return int(total)
    inp = getattr(usage, "total_input_tokens", 0) or 0
    out = getattr(usage, "total_output_tokens", 0) or 0
    return int(inp) + int(out)


def _get_retryable_reason(exc: BaseException) -> Optional[str]:
    """Return a short reason string if exc is a retryable 429/5xx/transient error, else None."""
    status = getattr(exc, "status_code", None)
    if status is None:
        status = getattr(exc, "code", None)
    cls_name = exc.__class__.__name__
    msg = str(exc)

    if status == 429 or cls_name == "RateLimitError" or "RESOURCE_EXHAUSTED" in msg or "429" in msg:
        return "429 rate limit"
    if isinstance(status, int) and 500 <= status < 600:
        return f"HTTP {status} server error"
    if cls_name in ("InternalServerError", "ServerError") or any(
        tok in msg for tok in ("UNAVAILABLE", "INTERNAL", "HTTP 500", "HTTP 502", "HTTP 503", "HTTP 504")
    ):
        return "5xx server error"
    if cls_name in ("APIConnectionError", "APITimeoutError") or any(
        tok in msg
        for tok in (
            "Connection reset",
            "RemoteProtocolError",
            "ReadError",
            "Server disconnected",
            "timed out",
        )
    ):
        return "transient network error"
    return None


def extract_invoice_with_gemini(
    image_bytes: bytes,
    filename: str = "invoice.png",
    mime_type: Optional[str] = None,
    model_override: Optional[str] = None,
    max_retries: int = 3,
    base_delay: float = 1.0,
) -> tuple[InvoiceExtraction, str, int]:
    """Run Gemini 4 structured multimodal extraction + bounding boxes.

    Returns (InvoiceExtraction, model_used, total_tokens).
    """
    client = _get_client()
    model_name = (model_override or GEMINI_EXTRACTION_MODEL).strip()
    resolved_mime = mime_type or _guess_mime_type(filename)
    payload_bytes = image_bytes
    # Prefer a bounded page-1 PNG so PDF uploads share the same raster + bbox path
    # and avoid shipping a heavier multi-page document to gemini-helium.
    if resolved_mime == "application/pdf" or image_bytes[:4] == b"%PDF":
        preview_png = render_pdf_page1_png(image_bytes)
        if preview_png:
            payload_bytes = preview_png
            resolved_mime = "image/png"
    b64_data = base64.b64encode(payload_bytes).decode("utf-8")

    media_part = (
        {"type": "document", "data": b64_data, "mime_type": "application/pdf"}
        if resolved_mime == "application/pdf"
        else {"type": "image", "data": b64_data, "mime_type": resolved_mime}
    )

    create_kwargs = {
        "model": model_name,
        "input": [
            {"type": "text", "text": EXTRACTION_PROMPT},
            media_part,
        ],
        "response_format": {
            "type": "text",
            "mime_type": "application/json",
            "schema": InvoiceExtraction.model_json_schema(),
        },
        "store": False,
    }
    if GEMINI_EXTRACTION_THINKING_LEVEL:
        create_kwargs["generation_config"] = {"thinking_level": GEMINI_EXTRACTION_THINKING_LEVEL}

    interaction = None
    for attempt in range(max_retries + 1):
        try:
            interaction = client.interactions.create(**create_kwargs)
            break
        except Exception as exc:
            reason = _get_retryable_reason(exc)
            if attempt < max_retries and reason is not None:
                delay = base_delay * (2**attempt)
                if delay > 0:
                    delay += random.uniform(0.0, 0.2)
                    time.sleep(delay)
                continue
            raise

    output_text = interaction.output_text
    if not output_text:
        raise RuntimeError(f"Gemini extractor ({model_name}) returned empty output_text.")

    extraction = InvoiceExtraction.model_validate_json(output_text)

    # Defensive clamping of normalized 0..1000 bounding boxes
    for bb in extraction.bounding_boxes:
        if len(bb.box_2d) == 4:
            ymin, xmin, ymax, xmax = [max(0, min(1000, int(v))) for v in bb.box_2d]
            if ymax <= ymin:
                ymax = min(1000, ymin + 18)
            if xmax <= xmin:
                xmax = min(1000, xmin + 40)
            bb.box_2d = [ymin, xmin, ymax, xmax]

    tokens_used = _extract_tokens(interaction)
    return extraction, model_name, tokens_used
