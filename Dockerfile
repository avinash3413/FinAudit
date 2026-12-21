FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FINAUDIT_DB_PATH=/app/data/finaudit.db \
    FINAUDIT_UPLOAD_DIR=/app/data/uploads \
    PORT=8080

# Minimal OS libraries required by opencv-python-headless on Debian slim.
# PDF page-1 PNG previews use pypdfium2 wheels; no poppler/pdf2image system packages are required.
RUN apt-get update && apt-get install -y --no-install-recommends \
    libglib2.0-0 \
    libxcb1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY templates ./templates
COPY static ./static
COPY demo_data ./demo_data

# Defense-in-depth: never bake private key into container image & run as non-root
RUN rm -f /app/demo_data/keys/irp_private_key.pem \
    && mkdir -p /app/data/uploads /app/data/sessions \
    && addgroup --system appuser \
    && adduser --system --ingroup appuser --no-create-home appuser \
    && chown -R appuser:appuser /app/data

USER appuser

EXPOSE 8080

CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8080}"]
