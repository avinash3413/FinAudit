"""FinAudit FastAPI Application — Neuro-symbolic GST Compliance & DRC-01C Defense Workbench."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import csv
from http.cookies import SimpleCookie
import io
import json
import logging
import re
import secrets
import time
import uuid
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Optional

from PIL import Image, UnidentifiedImageError

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from starlette.requests import Request

from app import config as cfg
from app import db
from app.config import (
    DEMO_INVOICE_CATALOG,
    DEMO_INVOICES_DIR,
    GEMINI_AGENT_MODEL,
    GEMINI_API_KEY,
    GEMINI_DECISION_MODEL,
    GEMINI_EXTRACTION_MODEL,
    DEMO_DATA_DIR,
    OFFICIAL_CBIC_FIXTURES,
    POLICY_FIXTURES,
    ROOT_DIR,
    UPLOAD_DIR,
    is_demo_mode_enabled,
    is_session_isolation_enabled,
)
from app.gemini_agent import run_investigation, stream_investigation
from app.gemini_extractor import extract_invoice_with_gemini
from app.models import InvoiceAuditRecord, PolicyPatch
from app.privacy import DPDPShield
from app import audit_pack, policy_engine
from app.reconciler import (
    normalize_gstr2b_payload,
    reconcile_active_dataset,
    reconcile_datasets,
    reconcile_demo,
    sync_audited_invoices_into_reconciliation,
)
from app.verifier import render_pdf_page1_png, try_tier0_qr_verification, verify_invoice

SESSION_COOKIE_NAME = "finaudit_sid"
SESSION_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_STATIC_PREFIXES = ("/static/", "/demo-images/", "/uploads/", "/demo-data/")
_CLEANUP_INTERVAL_SECONDS = 1800
_last_session_cleanup_mono = 0.0


class SessionIsolationMiddleware:
    """Pure ASGI middleware providing per-browser SQLite isolation via ContextVar."""

    def __init__(self, asgi_app: Any) -> None:
        self.app = asgi_app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        global _last_session_cleanup_mono
        if scope.get("type") != "http" or not is_session_isolation_enabled():
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path") or "")
        if path.startswith(_STATIC_PREFIXES):
            await self.app(scope, receive, send)
            return

        headers = scope.get("headers") or []
        raw_cookie = ""
        forwarded_proto = ""
        for k, v in headers:
            kl = k.lower()
            if kl == b"cookie":
                raw_cookie = v.decode("latin-1")
            elif kl == b"x-forwarded-proto":
                forwarded_proto = v.decode("latin-1").strip().lower()

        sid: Optional[str] = None
        if raw_cookie:
            jar = SimpleCookie()
            try:
                jar.load(raw_cookie)
                morsel = jar.get(SESSION_COOKIE_NAME)
                if morsel and SESSION_ID_RE.fullmatch(morsel.value):
                    sid = morsel.value
            except Exception:
                sid = None

        minted = False
        if not sid:
            sid = secrets.token_hex(16)
            minted = True

        session_dir = cfg.SESSION_DB_DIR.resolve()
        db_path = (session_dir / f"{sid}.db").resolve()
        if not db_path.is_relative_to(session_dir):
            sid = secrets.token_hex(16)
            minted = True
            db_path = (session_dir / f"{sid}.db").resolve()

        now_mono = time.monotonic()
        if (now_mono - _last_session_cleanup_mono) >= _CLEANUP_INTERVAL_SECONDS:
            _last_session_cleanup_mono = now_mono
            try:
                db.cleanup_stale_session_dbs(session_dir, cfg.SESSION_TTL_SECONDS)
            except Exception:
                logger.warning("Periodic session DB cleanup failed", exc_info=True)

        is_https = scope.get("scheme") == "https" or forwarded_proto == "https"
        cookie_parts = [
            f"{SESSION_COOKIE_NAME}={sid}",
            "Path=/",
            "HttpOnly",
            "SameSite=Lax",
        ]
        if is_https:
            cookie_parts.append("Secure")
        cookie_header_val = "; ".join(cookie_parts).encode("latin-1")

        async def _send_wrapper(message: dict[str, Any]) -> None:
            if minted and message.get("type") == "http.response.start":
                resp_headers = list(message.get("headers") or [])
                resp_headers.append((b"set-cookie", cookie_header_val))
                message = {**message, "headers": resp_headers}
            await send(message)

        token = db.set_session_db_path(str(db_path))
        try:
            await self.app(scope, receive, _send_wrapper)
        finally:
            db.reset_session_db_path(token)


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    db.init_db()
    if is_session_isolation_enabled():
        try:
            db.cleanup_stale_session_dbs(cfg.SESSION_DB_DIR, cfg.SESSION_TTL_SECONDS)
        except Exception:
            logger.warning("Startup session DB cleanup failed", exc_info=True)
    yield


app = FastAPI(title="FinAudit — Gemini 4 GST Audit & Defense Workbench", lifespan=_lifespan)
logger = logging.getLogger(__name__)
app.add_middleware(SessionIsolationMiddleware)


@app.middleware("http")
async def _security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    return response


STATIC_DIR = ROOT_DIR / "static"
TEMPLATES_DIR = ROOT_DIR / "templates"
STATIC_DIR.mkdir(parents=True, exist_ok=True)
TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
app.mount("/demo-images", StaticFiles(directory=str(DEMO_INVOICES_DIR)), name="demo-images")
app.mount("/uploads", StaticFiles(directory=str(UPLOAD_DIR)), name="uploads")

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
ALLOWED_INVOICE_SUFFIXES = (".png", ".jpg", ".jpeg", ".webp", ".pdf")
MAX_INVOICE_UPLOAD_BYTES = 15 * 1024 * 1024
MAX_RECON_UPLOAD_BYTES = 10 * 1024 * 1024
MAX_IMAGE_PIXELS = 60_000_000
MAX_PDF_PAGE_POINTS_AREA = 200_000_000
MAX_RECON_ROWS = 10_000


def _safe_json_for_script(raw: str) -> str:
    """Escape HTML-significant and JS line-separator characters for safe inline <script> embedding."""
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


async def _read_upload_limited(upload: UploadFile, max_bytes: int, label: str = "File") -> bytes:
    """Read an UploadFile in chunks, enforcing empty-file and max-byte limits before buffering."""
    chunks: list[bytes] = []
    total = 0
    chunk_size = 256 * 1024
    while True:
        chunk = await upload.read(chunk_size)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=400,
                detail=f"{label} exceeds {max_bytes // (1024 * 1024)}MB limit.",
            )
        chunks.append(chunk)
    data = b"".join(chunks)
    if not data:
        raise HTTPException(status_code=400, detail=f"{label} is empty (0 bytes).")
    return data


def _validate_invoice_upload(content: bytes, suffix: str) -> str:
    """Validate magic bytes and basic image/PDF dimension limits before persisting to disk."""
    if suffix == ".png":
        if not content.startswith(b"\x89PNG\r\n\x1a\n"):
            raise HTTPException(status_code=400, detail="File contents do not match PNG signature.")
        mime = "image/png"
    elif suffix in (".jpg", ".jpeg"):
        if not content.startswith(b"\xff\xd8\xff"):
            raise HTTPException(status_code=400, detail="File contents do not match JPEG signature.")
        mime = "image/jpeg"
    elif suffix == ".webp":
        if len(content) < 12 or content[:4] != b"RIFF" or content[8:12] != b"WEBP":
            raise HTTPException(status_code=400, detail="File contents do not match WEBP signature.")
        mime = "image/webp"
    elif suffix == ".pdf":
        if not content.startswith(b"%PDF-"):
            raise HTTPException(status_code=400, detail="File contents do not match PDF signature.")
        try:
            import pypdfium2 as pdfium  # type: ignore

            pdf = pdfium.PdfDocument(content)
            try:
                if len(pdf) > 0:
                    w, h = pdf[0].get_size()
                    if float(w) * float(h) > MAX_PDF_PAGE_POINTS_AREA:
                        raise HTTPException(
                            status_code=400,
                            detail="PDF page dimensions exceed safe rendering limit.",
                        )
            finally:
                close_fn = getattr(pdf, "close", None)
                if callable(close_fn):
                    close_fn()
        except HTTPException:
            raise
        except Exception:
            # Allow minimal valid-%PDF header payloads (e.g. test stubs) through to downstream extractor.
            pass
        return "application/pdf"
    else:
        raise HTTPException(status_code=400, detail="Unsupported file type. Upload PNG, JPG, WEBP, or PDF.")

    prev_limit = Image.MAX_IMAGE_PIXELS
    try:
        Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
        with Image.open(io.BytesIO(content)) as img:
            w, h = img.size
            if w <= 0 or h <= 0 or (w * h) > MAX_IMAGE_PIXELS:
                raise HTTPException(
                    status_code=400,
                    detail="Image dimensions exceed 60MP safety limit.",
                )
    except HTTPException:
        raise
    except Image.DecompressionBombError as exc:
        raise HTTPException(status_code=400, detail="Image exceeds decompression safety limit.") from exc
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise HTTPException(status_code=400, detail="Invalid or corrupted image file.") from exc
    finally:
        Image.MAX_IMAGE_PIXELS = prev_limit
    return mime


class ReEvaluateRequest(BaseModel):
    effective_date: str
    reference_date: Optional[str] = None


class InvestigateRequest(BaseModel):
    target_type: str = "invoice"
    target_id: str
    artifact_type: str = "auto"
    dpdp_shield: bool = True


class PolicyIngestRequest(BaseModel):
    source_type: str = "manual_paste"
    source_label: str = ""
    text: str = ""
    fixture_id: Optional[str] = None
    dpdp_shield: bool = True


class PolicyScanRequest(BaseModel):
    query: str = "CBIC Central Tax Rate Notification Rule 88D Rule 47A"


class PolicyApproveRequest(BaseModel):
    reviewer_name: str = "CA Reviewer"
    reviewer_note: str = ""
    reevaluate_open_audits: bool = True


class PolicyRejectRequest(BaseModel):
    reviewer_name: str = "CA Reviewer"
    reviewer_note: str = ""


class PolicyRollbackRequest(BaseModel):
    reevaluate_open_audits: bool = True


def _build_policy_state() -> dict[str, Any]:
    active = db.get_active_policy()
    return {
        "active_policy": active.model_dump(),
        "versions": [v.model_dump() for v in db.list_policy_versions()],
        "proposals": [p.model_dump() for p in db.list_policy_proposals()],
        "fixtures": POLICY_FIXTURES,
        "official_fixtures": OFFICIAL_CBIC_FIXTURES,
        "decision_model": GEMINI_DECISION_MODEL,
    }


def _resolve_actor_role(request: Request) -> str:
    raw = (request.headers.get("X-FinAudit-Role") or "").strip().lower()
    return "partner_ca" if raw == "partner_ca" else "junior_associate"


def _approver_label(role: str) -> str:
    return "Partner CA" if role == "partner_ca" else "Junior Associate (Draft)"


def _require_partner_ca(request: Request) -> str:
    role = _resolve_actor_role(request)
    if role != "partner_ca":
        raise HTTPException(
            status_code=403,
            detail="Maker-Checker Violation: Partner CA sign-off required",
        )
    return role


def _preview_url_for_upload(filename: str, image_url: str, image_bytes: bytes) -> Optional[str]:
    """Persist a page-1 PNG preview for uploaded PDFs so Tab 1 can overlay 2D boxes on an <img>."""
    if not str(filename).lower().endswith(".pdf") and image_bytes[:4] != b"%PDF":
        return image_url
    png = render_pdf_page1_png(image_bytes)
    if not png:
        return None
    preview_name = f"{Path(filename).stem}.preview.png"
    preview_path = UPLOAD_DIR / preview_name
    preview_path.write_bytes(png)
    return f"/uploads/{preview_name}"


def _audit_image_bytes(
    image_bytes: bytes,
    filename: str,
    image_url: str,
    is_demo: bool,
    mime_type: Optional[str] = None,
    actor_role: str = "junior_associate",
) -> InvoiceAuditRecord:
    """Run Tier 0 QR check → Gemini 4 extraction (if needed) → deterministic verification."""
    t0 = time.perf_counter()
    active_pol = db.get_active_policy()

    # Step 1: Tier 0 cryptographic fast-path (0 LLM tokens)
    qr_ok, qr_extraction, qr_meta = try_tier0_qr_verification(image_bytes, filename=filename)
    if qr_ok and qr_extraction is not None:
        verification = verify_invoice(
            qr_extraction,
            from_tier0=True,
            qr_metadata=qr_meta,
            policy=active_pol.parameters,
            policy_version_id=active_pol.version_id,
        )
        latency_ms = int((time.perf_counter() - t0) * 1000)
        record = InvoiceAuditRecord(
            audit_id=f"aud_{uuid.uuid4().hex[:10]}",
            filename=filename,
            image_url=image_url,
            preview_url=_preview_url_for_upload(filename, image_url, image_bytes),
            is_demo=is_demo,
            model_used="Tier 0 Crypto (OpenCV + RS256)",
            tokens_used=0,
            latency_ms=latency_ms,
            policy_version_id=active_pol.version_id,
            actor_role=actor_role,
            approver_name=_approver_label(actor_role),
            policy_sha256=active_pol.record_sha256,
            extraction=qr_extraction,
            verification=verification,
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        db.save_audit(record)
        return record

    # Step 2: Tier 2 multimodal perception via Gemini 4 (`gemini-helium`)
    extraction, model_used, tokens_used = extract_invoice_with_gemini(
        image_bytes=image_bytes,
        filename=filename,
        mime_type=mime_type,
    )
    if qr_meta.get("qr_detected") and not extraction.has_qr:
        extraction.has_qr = True

    # Step 3: Deterministic zero-hallucination Python verification (may escalate to Tier 3)
    verification = verify_invoice(
        extraction,
        from_tier0=False,
        qr_metadata=qr_meta if qr_meta else None,
        policy=active_pol.parameters,
        policy_version_id=active_pol.version_id,
    )
    latency_ms = int((time.perf_counter() - t0) * 1000)
    record = InvoiceAuditRecord(
        audit_id=f"aud_{uuid.uuid4().hex[:10]}",
        filename=filename,
        image_url=image_url,
        preview_url=_preview_url_for_upload(filename, image_url, image_bytes),
        is_demo=is_demo,
        model_used=model_used,
        tokens_used=tokens_used,
        latency_ms=latency_ms,
        policy_version_id=active_pol.version_id,
        actor_role=actor_role,
        approver_name=_approver_label(actor_role),
        policy_sha256=active_pol.record_sha256,
        extraction=extraction,
        verification=verification,
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    db.save_audit(record)
    return record


# ---------------------------------------------------------------------------
# HTML View
# ---------------------------------------------------------------------------


def _build_saved_resolutions_map(
    audits: list[InvoiceAuditRecord],
    recon: Optional[Any],
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for a in audits:
        res_list = db.get_resolutions_for_target("invoice", a.audit_id)
        if res_list:
            out[f"invoice:{a.audit_id}"] = res_list[0].model_dump()
    if recon is not None:
        r_list = db.get_resolutions_for_target("reconciliation", recon.run_id)
        if r_list:
            out["reconciliation"] = r_list[0].model_dump()
    return out


@app.get("/", response_class=HTMLResponse)
def index(request: Request) -> HTMLResponse:
    audits = db.list_audits(latest_per_filename=True)
    recon = db.get_latest_reconciliation()
    kpis = db.get_dashboard_kpis()
    audit_by_file = {a.filename: a.model_dump() for a in audits}
    policy_state = _build_policy_state()
    saved_resolutions = _build_saved_resolutions_map(audits, recon)
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "extraction_model": GEMINI_EXTRACTION_MODEL,
            "agent_model": GEMINI_AGENT_MODEL,
            "decision_model": GEMINI_DECISION_MODEL,
            "has_api_key": bool(GEMINI_API_KEY),
            "demo_mode": is_demo_mode_enabled(),
            "catalog": DEMO_INVOICE_CATALOG,
            "policy_fixtures": POLICY_FIXTURES,
            "official_cbic_fixtures": OFFICIAL_CBIC_FIXTURES,
            "audits_json": _safe_json_for_script(json.dumps([a.model_dump() for a in audits])),
            "audit_by_file_json": _safe_json_for_script(json.dumps(audit_by_file)),
            "recon_json": _safe_json_for_script(recon.model_dump_json()) if recon else "null",
            "kpis_json": _safe_json_for_script(json.dumps(kpis)),
            "policy_state_json": _safe_json_for_script(json.dumps(policy_state)),
            "saved_resolutions_json": _safe_json_for_script(json.dumps(saved_resolutions)),
        },
    )


# ---------------------------------------------------------------------------
# Health & KPIs
# ---------------------------------------------------------------------------


@app.get("/health")
def health() -> dict[str, Any]:
    active_pol = db.get_active_policy()
    chain_ok, _ = db.verify_policy_hash_chain(db.list_policy_versions())
    return {
        "status": "ok",
        "extraction_model": GEMINI_EXTRACTION_MODEL,
        "agent_model": GEMINI_AGENT_MODEL,
        "decision_model": GEMINI_DECISION_MODEL,
        "active_policy_version": active_pol.version_id,
        "policy_chain_valid": chain_ok,
        "dpdp_default": True,
        "gemini_api_key_configured": bool(GEMINI_API_KEY),
    }


@app.get("/api/kpis")
def api_kpis() -> dict[str, Any]:
    return db.get_dashboard_kpis()


@app.post("/api/demo/reset")
def api_demo_reset() -> dict[str, Any]:
    if not is_demo_mode_enabled():
        raise HTTPException(status_code=404, detail="Demo reset is disabled.")
    db.reset_current_db()
    return {
        "status": "reset",
        **_build_policy_state(),
        "kpis": db.get_dashboard_kpis(),
        "audits": [],
        "recon": None,
    }


@app.get("/api/demo/catalog")
def api_demo_catalog() -> list[dict[str, Any]]:
    audits = {a.filename: a for a in db.list_audits(latest_per_filename=True)}
    out = []
    for item in DEMO_INVOICE_CATALOG:
        a = audits.get(item["filename"])
        out.append(
            {
                **item,
                "image_url": f"/demo-images/{item['filename']}",
                "audited": a is not None,
                "audit_id": a.audit_id if a else None,
                "decision": a.verification.decision if a else None,
                "router_tier": a.verification.router_tier if a else None,
                "tokens_used": a.tokens_used if a else None,
            }
        )
    return out


# ---------------------------------------------------------------------------
# Invoice Auditing Endpoints
# ---------------------------------------------------------------------------


@app.get("/api/invoices")
def api_list_invoices() -> list[dict[str, Any]]:
    return [a.model_dump() for a in db.list_audits(latest_per_filename=True)]


@app.get("/api/invoices/{audit_id}")
def api_get_invoice(audit_id: str) -> dict[str, Any]:
    rec = db.get_audit(audit_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Audit record not found.")
    return {
        **rec.model_dump(),
        "resolutions": [r.model_dump() for r in db.get_resolutions_for_target("invoice", audit_id)],
    }


@app.get("/api/invoices/{audit_id}/preview")
def api_invoice_preview(audit_id: str) -> Response:
    rec = db.get_audit(audit_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Audit record not found.")
    preview_url = rec.preview_url or ""
    if preview_url.startswith("/uploads/"):
        preview_path = UPLOAD_DIR / Path(preview_url).name
        if preview_path.is_file():
            return Response(content=preview_path.read_bytes(), media_type="image/png")
    source_url = rec.image_url or ""
    source_path: Optional[Path] = None
    if source_url.startswith("/uploads/"):
        source_path = UPLOAD_DIR / Path(source_url).name
    elif source_url.startswith("/demo-images/"):
        source_path = DEMO_INVOICES_DIR / Path(source_url).name
    if source_path is None or not source_path.is_file():
        raise HTTPException(status_code=404, detail="Invoice preview source not found.")
    raw = source_path.read_bytes()
    if raw[:4] == b"%PDF":
        png = render_pdf_page1_png(raw)
        if not png:
            raise HTTPException(status_code=422, detail="Could not render PDF page preview.")
        return Response(content=png, media_type="image/png")
    suffix = source_path.suffix.lower()
    media = "image/jpeg" if suffix in {".jpg", ".jpeg"} else "image/webp" if suffix == ".webp" else "image/png"
    return Response(content=raw, media_type=media)


@app.get("/demo-data/{filename}")
def api_demo_data_file(filename: str) -> Response:
    if filename != "gstr2b_gstn_official.json":
        raise HTTPException(status_code=404, detail="Demo data file not found.")
    path = DEMO_DATA_DIR / filename
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Demo data file not found.")
    return Response(content=path.read_bytes(), media_type="application/json")


@app.get("/api/invoices/{audit_id}/audit-pack")
def api_invoice_audit_pack(audit_id: str) -> Response:
    try:
        zip_bytes, zip_name = audit_pack.build_invoice_audit_pack(audit_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{zip_name}"'},
    )


@app.post("/api/invoices/audit-demo/{filename}")
async def api_audit_demo(filename: str, request: Request) -> dict[str, Any]:
    if not SAFE_FILENAME_RE.match(filename):
        raise HTTPException(status_code=400, detail="Invalid filename.")
    suffix = Path(filename).suffix.lower()
    if suffix not in ALLOWED_INVOICE_SUFFIXES:
        raise HTTPException(
            status_code=400,
            detail="Unsupported demo file type. Only PNG, JPG, WEBP, and PDF invoices can be audited.",
        )
    demo_root = DEMO_INVOICES_DIR.resolve()
    path = (DEMO_INVOICES_DIR / filename).resolve()
    if not path.is_relative_to(demo_root) or not path.is_file():
        raise HTTPException(status_code=404, detail=f"Demo invoice not found: {filename}")
    if suffix == ".pdf":
        mime = "application/pdf"
    elif suffix in (".jpg", ".jpeg"):
        mime = "image/jpeg"
    else:
        mime = f"image/{suffix.lstrip('.')}"
    role = _resolve_actor_role(request)
    try:
        image_bytes = path.read_bytes()
        record = await asyncio.to_thread(
            _audit_image_bytes,
            image_bytes,
            filename,
            f"/demo-images/{filename}",
            True,
            mime,
            role,
        )
        return {"audit": record.model_dump(), "kpis": db.get_dashboard_kpis()}
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Demo audit failed for %s", filename)
        raise HTTPException(status_code=500, detail="Audit processing failed due to an internal error.") from exc


@app.post("/api/invoices/audit-all-demo")
async def api_audit_all_demo(request: Request) -> dict[str, Any]:
    sem = asyncio.Semaphore(3)
    results: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    role = _resolve_actor_role(request)

    async def _run_one(item: dict[str, Any]) -> None:
        fname = item["filename"]
        path = DEMO_INVOICES_DIR / fname
        async with sem:
            try:
                rec = await asyncio.to_thread(
                    _audit_image_bytes,
                    path.read_bytes(),
                    fname,
                    f"/demo-images/{fname}",
                    True,
                    "image/png",
                    role,
                )
                results.append(rec.model_dump())
            except Exception as exc:
                errors.append({"filename": fname, "error": str(exc)})

    await asyncio.gather(*(_run_one(item) for item in DEMO_INVOICE_CATALOG))
    results.sort(key=lambda r: r["filename"])
    return {"audits": results, "errors": errors, "kpis": db.get_dashboard_kpis()}


@app.post("/api/invoices/upload")
async def api_upload_invoice(request: Request, file: UploadFile = File(...)) -> dict[str, Any]:
    if not file.filename:
        raise HTTPException(status_code=400, detail="Missing filename.")
    suffix = Path(file.filename).suffix.lower()
    if suffix not in ALLOWED_INVOICE_SUFFIXES:
        raise HTTPException(status_code=400, detail="Unsupported file type. Upload PNG, JPG, WEBP, or PDF.")
    content = await _read_upload_limited(file, MAX_INVOICE_UPLOAD_BYTES, label="Invoice file")
    mime = _validate_invoice_upload(content, suffix)
    safe_name = f"{uuid.uuid4().hex[:8]}_{re.sub(r'[^A-Za-z0-9._-]', '_', file.filename)}"
    save_path = UPLOAD_DIR / safe_name
    save_path.write_bytes(content)
    role = _resolve_actor_role(request)
    try:
        record = await asyncio.to_thread(
            _audit_image_bytes,
            content,
            safe_name,
            f"/uploads/{safe_name}",
            False,
            mime,
            role,
        )
        return {"audit": record.model_dump(), "kpis": db.get_dashboard_kpis()}
    except RuntimeError as exc:
        save_path.unlink(missing_ok=True)
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        save_path.unlink(missing_ok=True)
        logger.exception("Uploaded invoice audit failed for %s", safe_name)
        raise HTTPException(status_code=500, detail="Audit processing failed due to an internal error.") from exc


@app.post("/api/invoices/{audit_id}/re-evaluate")
def api_re_evaluate_invoice(audit_id: str, body: ReEvaluateRequest) -> dict[str, Any]:
    rec = db.get_audit(audit_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Audit record not found.")
    try:
        eff_date = date.fromisoformat(body.effective_date.strip()[:10])
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="effective_date must be YYYY-MM-DD.") from exc
    if body.reference_date and body.reference_date.strip():
        try:
            ref_date = date.fromisoformat(body.reference_date.strip()[:10])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="reference_date must be YYYY-MM-DD.") from exc
    else:
        ref_date = eff_date

    t0 = time.perf_counter()
    active_pol = db.get_active_policy()
    # Non-persisted "what-if" preview: reset bbox statuses on in-memory copy only
    for bb in rec.extraction.bounding_boxes:
        bb.status = "ok"
    rec.verification = verify_invoice(
        rec.extraction,
        effective_date=eff_date,
        reference_date=ref_date,
        from_tier0=(rec.verification.qr_verified and rec.tokens_used == 0),
        qr_metadata=rec.verification.qr_metadata,
        policy=active_pol.parameters,
        policy_version_id=active_pol.version_id,
    )
    rec.policy_version_id = active_pol.version_id
    rec.latency_ms = int((time.perf_counter() - t0) * 1000)
    return {"audit": rec.model_dump(), "kpis": db.get_dashboard_kpis(), "is_preview": True}


# ---------------------------------------------------------------------------
# Reconciliation Endpoints
# ---------------------------------------------------------------------------


@app.post("/api/reconcile/demo")
def api_reconcile_demo(request: Request) -> dict[str, Any]:
    active_pol = db.get_active_policy()
    role = _resolve_actor_role(request)
    report = reconcile_active_dataset(policy=active_pol.parameters, policy_version_id=active_pol.version_id)
    report.actor_role = role
    report.approver_name = _approver_label(role)
    report.policy_sha256 = active_pol.record_sha256
    db.save_reconciliation(report)
    return {"reconciliation": report.model_dump(), "kpis": db.get_dashboard_kpis()}


@app.post("/api/reconcile/reset")
def api_reconcile_reset(request: Request) -> dict[str, Any]:
    db.clear_active_recon_dataset()
    active_pol = db.get_active_policy()
    role = _resolve_actor_role(request)
    report = reconcile_demo(policy=active_pol.parameters, policy_version_id=active_pol.version_id)
    report.actor_role = role
    report.approver_name = _approver_label(role)
    report.policy_sha256 = active_pol.record_sha256
    db.save_reconciliation(report)
    return {"reconciliation": report.model_dump(), "kpis": db.get_dashboard_kpis()}


@app.post("/api/reconcile/sync-audits")
def api_reconcile_sync_audits(request: Request) -> dict[str, Any]:
    active_pol = db.get_active_policy()
    role = _resolve_actor_role(request)
    report, added_count, quarantined_count = sync_audited_invoices_into_reconciliation(
        policy=active_pol.parameters,
        policy_version_id=active_pol.version_id,
        actor_role=role,
        approver_name=_approver_label(role),
        policy_sha256=active_pol.record_sha256,
    )
    return {
        "reconciliation": report.model_dump(),
        "synced_added": added_count,
        "quarantined_blocked": quarantined_count,
        "kpis": db.get_dashboard_kpis(),
    }


@app.post("/api/reconcile/upload")
async def api_reconcile_upload(
    request: Request,
    purchase_register: UploadFile = File(...),
    gstr2b: UploadFile = File(...),
) -> dict[str, Any]:
    pr_bytes = await _read_upload_limited(
        purchase_register, MAX_RECON_UPLOAD_BYTES, label="Purchase Register CSV"
    )
    g2b_bytes = await _read_upload_limited(
        gstr2b, MAX_RECON_UPLOAD_BYTES, label="GSTR-2B JSON"
    )
    try:
        pr_text = pr_bytes.decode("utf-8-sig")
        g2b_text = g2b_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=400, detail="Uploaded files must be valid UTF-8 text.") from exc

    try:
        g2b_obj = json.loads(g2b_text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise HTTPException(status_code=400, detail="Invalid GSTR-2B JSON file.") from exc
    if not isinstance(g2b_obj, dict):
        raise HTTPException(status_code=400, detail="GSTR-2B JSON must be a top-level JSON object.")
    try:
        normalized_g2b = normalize_gstr2b_payload(g2b_obj)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    records = normalized_g2b.get("records", [])
    if not isinstance(records, list):
        raise HTTPException(status_code=400, detail="GSTR-2B JSON 'records' field must be a list.")
    if len(records) > MAX_RECON_ROWS:
        raise HTTPException(
            status_code=400,
            detail=f"GSTR-2B JSON exceeds {MAX_RECON_ROWS:,}-row safety limit.",
        )

    try:
        pr_reader = csv.DictReader(io.StringIO(pr_text))
        if not pr_reader.fieldnames:
            raise HTTPException(status_code=400, detail="Purchase Register CSV is missing a header row.")
        pr_count = 0
        for row in pr_reader:
            if any(str(v or "").strip() for v in row.values()):
                pr_count += 1
                if pr_count > MAX_RECON_ROWS:
                    raise HTTPException(
                        status_code=400,
                        detail=f"Purchase Register CSV exceeds {MAX_RECON_ROWS:,}-row safety limit.",
                    )
    except HTTPException:
        raise
    except csv.Error as exc:
        raise HTTPException(status_code=400, detail="Malformed Purchase Register CSV file.") from exc

    try:
        active_pol = db.get_active_policy()
        role = _resolve_actor_role(request)
        pr_fn = purchase_register.filename or "custom_pr.csv"
        g2b_fn = gstr2b.filename or "custom_gstr2b.json"
        report = reconcile_datasets(
            pr_text, g2b_text, policy=active_pol.parameters, policy_version_id=active_pol.version_id
        )
        db.save_active_recon_dataset(pr_text, g2b_text, pr_filename=pr_fn, gstr2b_filename=g2b_fn)
        report.dataset_source = "custom"
        report.pr_filename = pr_fn
        report.gstr2b_filename = g2b_fn
        report.actor_role = role
        report.approver_name = _approver_label(role)
        report.policy_sha256 = active_pol.record_sha256
        db.save_reconciliation(report)
        return {"reconciliation": report.model_dump(), "kpis": db.get_dashboard_kpis()}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Custom reconciliation upload failed")
        raise HTTPException(status_code=400, detail="Reconciliation failed: invalid CSV or JSON structure.") from exc


@app.get("/api/reconciliation/{run_id}/audit-pack")
def api_reconciliation_audit_pack(run_id: str) -> Response:
    try:
        zip_bytes, zip_name = audit_pack.build_reconciliation_audit_pack(run_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{zip_name}"'},
    )


@app.get("/api/reconcile/latest")
def api_reconcile_latest() -> dict[str, Any]:
    recon = db.get_latest_reconciliation()
    if not recon:
        return {"reconciliation": None, "resolutions": []}
    resolutions = db.get_resolutions_for_target("reconciliation", recon.run_id)
    return {
        "reconciliation": recon.model_dump(),
        "resolutions": [r.model_dump() for r in resolutions],
    }


# ---------------------------------------------------------------------------
# Autonomous Gemini 4 Investigation Agent (SSE Streaming + JSON)
# ---------------------------------------------------------------------------


def _validate_agent_target_exists(target_type: str, target_id: str) -> None:
    tid = (target_id or "").strip()
    if target_type == "invoice":
        if not tid or db.get_audit(tid) is None:
            raise HTTPException(status_code=404, detail=f"Audit record '{tid}' not found.")
    elif target_type == "reconciliation":
        if not tid or db.get_reconciliation(tid) is None:
            raise HTTPException(status_code=404, detail=f"Reconciliation run '{tid}' not found.")
    else:
        raise HTTPException(status_code=400, detail="Unsupported target_type.")


@app.get("/api/agent/investigate/stream")
async def api_agent_investigate_stream(
    target_type: str = Query(..., pattern="^(invoice|reconciliation)$"),
    target_id: str = Query(...),
    artifact_type: str = Query("auto", pattern="^(auto|drc01c_reply|vendor_email|rcm_checklist)$"),
    dpdp_shield: bool = Query(True),
) -> StreamingResponse:
    _validate_agent_target_exists(target_type, target_id)
    session_db = db.get_session_db_path()

    async def event_gen():
        tok = db.set_session_db_path(session_db)
        try:
            async for ev in stream_investigation(target_type, target_id, artifact_type, dpdp_shield=dpdp_shield):
                event_name = ev["event"]
                payload = json.dumps(ev["data"])
                yield f"event: {event_name}\ndata: {payload}\n\n"
        finally:
            db.reset_session_db_path(tok)

    return StreamingResponse(
        event_gen(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.post("/api/agent/investigate")
async def api_agent_investigate(body: InvestigateRequest) -> JSONResponse:
    _validate_agent_target_exists(body.target_type, body.target_id)
    try:
        res = await run_investigation(
            body.target_type,
            body.target_id,
            body.artifact_type,
            dpdp_shield=body.dpdp_shield,
        )
        return JSONResponse(res.model_dump())
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Agent investigation failed for %s:%s", body.target_type, body.target_id)
        raise HTTPException(status_code=500, detail="Investigation failed due to an internal error.") from exc


@app.get("/api/agent/resolutions/{target_type}/{target_id}")
def api_get_resolutions(target_type: str, target_id: str) -> list[dict[str, Any]]:
    return [r.model_dump() for r in db.get_resolutions_for_target(target_type, target_id)]


# ---------------------------------------------------------------------------
# Tab 3: HITL Regulatory Policy Gate Endpoints
# ---------------------------------------------------------------------------


@app.get("/api/policy/state")
def api_policy_state() -> dict[str, Any]:
    return {**_build_policy_state(), "kpis": db.get_dashboard_kpis()}


@app.post("/api/policy/ingest")
async def api_policy_ingest(body: PolicyIngestRequest) -> dict[str, Any]:
    text = body.text
    source_label = body.source_label
    source_type = body.source_type
    if body.fixture_id:
        fx = next(
            (
                f
                for f in [*POLICY_FIXTURES, *OFFICIAL_CBIC_FIXTURES]
                if f["fixture_id"] == body.fixture_id
            ),
            None,
        )
        if not fx:
            raise HTTPException(status_code=404, detail=f"Fixture not found: {body.fixture_id}")
        text = fx["text"]
        source_label = fx["source_label"]
        source_type = "fixture"
    if source_type not in ("fixture", "manual_paste", "live_search"):
        source_type = "manual_paste"
    if body.dpdp_shield and source_type == "manual_paste" and text:
        text = DPDPShield(region="asia-south1").mask_text(text)
    try:
        prop = await asyncio.to_thread(
            policy_engine.stage_from_text_or_fixture,
            source_type,  # type: ignore[arg-type]
            text,
            source_label,
        )
        return {"proposal": prop.model_dump(), **_build_policy_state(), "kpis": db.get_dashboard_kpis()}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Policy ingestion failed")
        raise HTTPException(status_code=500, detail="Policy ingestion failed due to an internal error.") from exc


@app.post("/api/policy/scan-live")
async def api_policy_scan_live(body: PolicyScanRequest) -> dict[str, Any]:
    masked_query = DPDPShield(region="asia-south1").mask_text(body.query or "")
    try:
        prop = await asyncio.to_thread(policy_engine.stage_from_live_search, masked_query)
        return {"proposal": prop.model_dump(), **_build_policy_state(), "kpis": db.get_dashboard_kpis()}
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Live CBIC scan failed")
        raise HTTPException(status_code=500, detail="Live CBIC scan failed due to an internal error.") from exc


@app.put("/api/policy/proposals/{proposal_id}")
def api_policy_update_proposal(proposal_id: str, patch: PolicyPatch, request: Request) -> dict[str, Any]:
    _require_partner_ca(request)
    try:
        prop = policy_engine.update_proposal_patch(proposal_id, patch)
        return {"proposal": prop.model_dump(), **_build_policy_state(), "kpis": db.get_dashboard_kpis()}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/policy/proposals/{proposal_id}/approve")
def api_policy_approve_proposal(proposal_id: str, body: PolicyApproveRequest, request: Request) -> dict[str, Any]:
    role = _require_partner_ca(request)
    try:
        res = policy_engine.approve_proposal(
            proposal_id=proposal_id,
            reviewer_name=body.reviewer_name,
            reviewer_note=body.reviewer_note,
            reevaluate_open_audits=body.reevaluate_open_audits,
            actor_role=role,
        )
        audits = [a.model_dump() for a in db.list_audits(latest_per_filename=True)]
        recon = db.get_latest_reconciliation()
        return {
            **res,
            **_build_policy_state(),
            "kpis": db.get_dashboard_kpis(),
            "audits": audits,
            "recon": recon.model_dump() if recon else None,
        }
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/policy/proposals/{proposal_id}/reject")
def api_policy_reject_proposal(proposal_id: str, body: PolicyRejectRequest, request: Request) -> dict[str, Any]:
    _require_partner_ca(request)
    try:
        prop = policy_engine.reject_proposal(proposal_id, body.reviewer_name, body.reviewer_note)
        return {"proposal": prop.model_dump(), **_build_policy_state(), "kpis": db.get_dashboard_kpis()}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/policy/rollback/{version_id}")
def api_policy_rollback(version_id: str, body: PolicyRollbackRequest, request: Request) -> dict[str, Any]:
    role = _require_partner_ca(request)
    try:
        res = policy_engine.rollback_to_version(
            version_id,
            reevaluate_open_audits=body.reevaluate_open_audits,
            actor_role=role,
            approver_name=_approver_label(role),
        )
        audits = [a.model_dump() for a in db.list_audits(latest_per_filename=True)]
        recon = db.get_latest_reconciliation()
        return {
            **res,
            **_build_policy_state(),
            "kpis": db.get_dashboard_kpis(),
            "audits": audits,
            "recon": recon.model_dump() if recon else None,
        }
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
