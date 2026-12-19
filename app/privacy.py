"""Live DPDP PII Shield — Deterministic Reversible In-Memory Tokenizer.

Masks personal and remittance PII before any Gemini 4 prompt or tool result
leaves the server. Token maps live strictly in server memory for the lifetime
of a single request and are NEVER persisted to SQLite or disk.
"""

from __future__ import annotations

import re
from typing import Any

# Ordered patterns prevent double-masking and protect corporate GSTINs/IRNs/decimals.
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9._%+-])"
)
# Dotless UPI VPA handles (e.g., "ifox@icici", "vendor.pay@okhdfcbank", "shop123@okaxis1").
_UPI_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-<])([A-Za-z0-9._-]{2,}@[A-Za-z][A-Za-z0-9]{1,19})(?![A-Za-z0-9._%+->])"
)
# Sole-proprietor GSTIN: 6th char (index 5, i.e., 4th char of PAN) == 'P'/'p' (Individual/Proprietor).
_PROPRIETOR_GSTIN_RE = re.compile(
    r"(?i)(?<![0-9A-Za-z])([0-9]{2})([A-Z]{3}P[A-Z][0-9]{4}[A-Z])([0-9A-Z]{3})(?![0-9A-Za-z])"
)
# Contextual IBAN (e.g., "IBAN: DE89370400440532013000" or "IBAN GB29 NWBK 6016 1331 9268 19").
_LABELED_IBAN_RE = re.compile(
    r"(?i)(\biban(?:\s*(?:no\.?|number|#))?\s*[:\-]?\s*)([A-Z]{2}[0-9]{2}(?:[\s\-]?[A-Z0-9]{2,4}){3,8})\b"
)
# Standalone compact IBAN (2-letter country + 2 check digits + 11-30 alnum chars with >=6 digits, avoiding 64-char IRNs).
_STANDALONE_IBAN_RE = re.compile(
    r"(?i)(?<![0-9A-Za-z<])([A-Z]{2}[0-9]{2}(?=(?:[A-Z0-9]*[0-9]){6})[A-Z0-9]{11,30})(?![0-9A-Za-z>])"
)
# Contextual bank account numbers (e.g., "Bank A/c: 50200048192834", "Acc. Number 2715500356").
_BANK_ACCT_RE = re.compile(
    r"(?i)(\b(?:bank\s+a/c|beneficiary\s+a/c|correspondent\s+a/c|a/c|acc\.?|acct|account)(?:\s*(?:no\.?|number|#))?\s*[:\-]?\s*)([0-9][0-9 \-]{7,18}[0-9])\b"
)
# Indian IFSC code (case-insensitive): 4 letters + '0' + 6 alphanumeric with at least one digit.
_IFSC_RE = re.compile(
    r"(?i)(?<![0-9A-Za-z<])([A-Z]{4}0(?=[A-Z0-9]*[0-9])[A-Z0-9]{6})(?![0-9A-Za-z>])"
)
# Standalone 10-character Indian PAN (case-insensitive; excludes embedded segments of corporate GSTINs & hex IRNs).
_STANDALONE_PAN_RE = re.compile(
    r"(?i)(?<![0-9A-Za-z<])([A-Z]{5}[0-9]{4}[A-Z])(?![0-9A-Za-z>])"
)
# Indian Aadhaar numbers: 12 digits starting 2-9 (grouped 4-4-4 or bare 12 digits; excludes dates & 16-digit cards).
_AADHAAR_GROUPED_RE = re.compile(
    r"(?<![0-9A-Za-z<\-])([2-9][0-9]{3}[\s\-][0-9]{4}[\s\-][0-9]{4})(?![0-9A-Za-z>\-])"
)
_AADHAAR_BARE_RE = re.compile(
    r"(?<![0-9A-Za-z<.\-])([2-9][0-9]{11})(?!\.\d)(?![0-9A-Za-z>\-])"
)
# International phone numbers with explicit non-India +CC country code (e.g., "+1-415-555-0199", "+44 20 7946 0958").
_INTL_PHONE_RE = re.compile(
    r"(?<![0-9A-Za-z<.\-])(\+(?!91(?:\b|[\s\-]?[6-9]))[1-9][0-9]{0,2}[\s\-]?(?:\([0-9]{2,4}\)[\s\-]?|[0-9]{2,4}[\s\-])[0-9]{3,4}[\s\-][0-9]{3,4})(?!\.\d)(?![0-9A-Za-z>\-])"
)
# Indian mobile / phone numbers (+91 / 91 / 0 prefix optional; supports 10-digit, 5-5, and 3-3-4 formats; allows trailing punctuation like ".").
_PHONE_RE = re.compile(
    r"(?<![0-9A-Za-z<.\-])((?:\+91[\s\-]?|91[\s\-]|0)?(?:[6-9][0-9]{2}[\s\-][0-9]{3}[\s\-][0-9]{4}|[6-9][0-9]{4}[\s\-]?[0-9]{5}))(?!\.\d)(?![0-9A-Za-z>\-])"
)
# Labels preceding bare 10-digit or 12-digit numeric identifiers that are NOT phone/Aadhaar numbers.
_NON_PII_NUMBER_PREFIX_RE = re.compile(
    r"(?i)(?:\b(?:invoice|inv|bill|po|p\.o\.|ref|reference|doc|document|challan|order|eway|e-way|ewb|ack|receipt|taxable|total|amount|value|subtotal|inr|rs\.?)|₹)\s*(?:no\.?|number|#)?\s*[:\-]?\s*$"
)
# Partial placeholder at the tail of a streamed chunk.
_PARTIAL_TOKEN_TAIL_RE = re.compile(r"<[A-Z0-9_]{0,16}$")


_KEY_CATEGORY_MAP = {
    "bank_account": "BANK",
    "bank_ifsc": "BANK",
    "iban": "BANK",
    "supplier_pan": "PAN",
    "proprietor_pan": "PAN",
    "aadhaar": "AADHAAR",
    "aadhaar_number": "AADHAAR",
    "supplier_email": "EMAIL",
    "billing_email": "EMAIL",
    "supplier_phone": "PHONE",
    "contact_phone": "PHONE",
    "upi_id": "UPI",
}

# Structured fields whose bare numeric values should not be misclassified as phone/Aadhaar numbers.
_NON_PII_ID_KEYS = {
    "invoice_no",
    "pr_invoice_no",
    "gstr2b_invoice_no",
    "po_number",
    "hsn_code",
    "irn",
    "eway_bill_no",
    "taxable_value",
    "total_value",
    "cgst",
    "sgst",
    "igst",
    "audit_id",
    "run_id",
}


class DPDPShield:
    """Per-request reversible PII tokenizer supporting text, JSON structures, and SSE chunks."""

    def __init__(self, region: str = "asia-south1") -> None:
        self.region = region
        self._forward: dict[str, str] = {}
        self._reverse: dict[str, str] = {}
        self._counters: dict[str, int] = {}

    def _token_for(self, category: str, value: str) -> str:
        norm_key = f"{category}:{value}"
        existing = self._forward.get(norm_key)
        if existing is not None:
            return existing
        count = self._counters.get(category, 0) + 1
        self._counters[category] = count
        token = f"<{category}_{count}>"
        self._forward[norm_key] = token
        self._reverse[token] = value
        return token

    def _has_non_pii_prefix(self, text: str, start: int) -> bool:
        prefix = text[max(0, start - 32) : start]
        return bool(_NON_PII_NUMBER_PREFIX_RE.search(prefix))

    def mask_text(self, text: str, *, skip_bare_numbers: bool = False) -> str:
        if not text:
            return text

        # 1. Emails & dotless UPI VPAs
        out = _EMAIL_RE.sub(lambda m: self._token_for("EMAIL", m.group(0)), text)
        out = _UPI_RE.sub(lambda m: self._token_for("UPI", m.group(1)), out)

        # 2. Sole-proprietor PAN embedded inside 15-char GSTIN (6th char == 'P'/'p')
        out = _PROPRIETOR_GSTIN_RE.sub(
            lambda m: f"{m.group(1)}{self._token_for('PAN', m.group(2))}{m.group(3)}",
            out,
        )

        # 3. IBANs, labeled bank account numbers & IFSC codes
        out = _LABELED_IBAN_RE.sub(
            lambda m: f"{m.group(1)}{self._token_for('BANK', m.group(2).strip())}",
            out,
        )
        out = _STANDALONE_IBAN_RE.sub(lambda m: self._token_for("BANK", m.group(1)), out)
        out = _BANK_ACCT_RE.sub(
            lambda m: f"{m.group(1)}{self._token_for('BANK', m.group(2))}",
            out,
        )
        out = _IFSC_RE.sub(lambda m: self._token_for("BANK", m.group(0)), out)

        # 4. Standalone PANs (case-insensitive)
        out = _STANDALONE_PAN_RE.sub(lambda m: self._token_for("PAN", m.group(1)), out)

        # 5. Indian Aadhaar numbers (4-4-4 grouped, plus bare 12-digit unless non-PII labeled)
        out = _AADHAAR_GROUPED_RE.sub(lambda m: self._token_for("AADHAAR", m.group(1)), out)
        if not skip_bare_numbers:
            def _sub_bare_aadhaar(m: re.Match[str]) -> str:
                if self._has_non_pii_prefix(out, m.start()):
                    return m.group(0)
                return self._token_for("AADHAAR", m.group(1))

            out = _AADHAAR_BARE_RE.sub(_sub_bare_aadhaar, out)

        # 6. International & Indian phone numbers (guard bare 10-digit non-PII IDs/amounts)
        out = _INTL_PHONE_RE.sub(lambda m: self._token_for("PHONE", m.group(1)), out)

        def _sub_phone(m: re.Match[str]) -> str:
            val = m.group(1)
            is_bare_10 = len(val) == 10 and val.isdigit()
            if is_bare_10 and (skip_bare_numbers or self._has_non_pii_prefix(out, m.start())):
                return m.group(0)
            return self._token_for("PHONE", val)

        out = _PHONE_RE.sub(_sub_phone, out)

        return out

    def mask_data(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.mask_text(obj)
        if isinstance(obj, dict):
            masked: dict[Any, Any] = {}
            for k, v in obj.items():
                key_l = str(k).strip().lower()
                key_cat = _KEY_CATEGORY_MAP.get(key_l)
                if key_cat and isinstance(v, str) and v.strip():
                    # Mask raw field value directly even without an inline text label (e.g. bank_account: "4455...")
                    masked[k] = self._token_for(key_cat, v.strip())
                elif key_l in _NON_PII_ID_KEYS and isinstance(v, str):
                    masked[k] = self.mask_text(v, skip_bare_numbers=True)
                else:
                    masked[k] = self.mask_data(v)
            return masked
        if isinstance(obj, list):
            return [self.mask_data(item) for item in obj]
        if isinstance(obj, tuple):
            return tuple(self.mask_data(item) for item in obj)
        return obj

    def rehydrate(self, text: str) -> str:
        if not text or not self._reverse:
            return text
        out = text
        # Replace longest tokens first so <PAN_10> cannot collide with <PAN_1>.
        for token in sorted(self._reverse.keys(), key=len, reverse=True):
            if token in out:
                out = out.replace(token, self._reverse[token])
        return out

    def stream_rehydrate_chunk(self, chunk: str, holdback: str) -> tuple[str, str]:
        """Re-hydrate a streaming delta while holding back any incomplete `<TOKEN` suffix."""
        buf = (holdback or "") + (chunk or "")
        if not buf:
            return "", ""
        m = _PARTIAL_TOKEN_TAIL_RE.search(buf)
        if m:
            head = buf[: m.start()]
            tail = buf[m.start() :]
            return self.rehydrate(head), tail
        return self.rehydrate(buf), ""

    def metadata(self) -> dict[str, Any]:
        return {
            "enabled": True,
            "masked_count": len(self._reverse),
            "counts_by_type": dict(self._counters),
            "placeholders": list(self._reverse.keys()),
            "region": self.region,
        }
