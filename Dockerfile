# ============================================================
# Dockerfile — Django OWASP Vulnerable App
# Base: python:3.12-slim (Debian Bookworm)
# ============================================================

FROM python:3.12-slim

# Metadata
LABEL maintainer="DevSecOps Research"
LABEL description="Django OWASP Vulnerable App — AppSec Research"

# Python env vars
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Working directory
WORKDIR /app

# Cài system dependencies cần cho psycopg2 và curl (healthcheck)
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpq-dev \
        gcc \
        curl \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Cài Python dependencies trước khi copy code
# → Docker layer cache: chỉ rebuild layer này khi requirements.txt thay đổi
COPY requirements.txt /app/
RUN pip install --no-cache-dir -r requirements.txt \
    && pip install --no-cache-dir gunicorn psycopg2-binary

# Copy toàn bộ Django project
COPY owasp_demo/ /app/owasp_demo/

# Tạo non-root user (security best practice — không chạy app bằng root)
RUN groupadd --system django \
    && useradd --system --gid django --no-create-home django \
    && mkdir -p /var/log \
    && chown -R django:django /app /var/log

USER django

# Gunicorn port
EXPOSE 8000

# Healthcheck — quan trọng để docker compose biết app sẵn sàng
# và Jenkins/ZAP đợi đúng thời điểm trước khi scan
HEALTHCHECK --interval=30s --timeout=10s --start-period=45s --retries=3 \
    CMD curl -sf http://localhost:8000/ > /dev/null || exit 1

WORKDIR /app/owasp_demo

CMD ["gunicorn", \
     "--bind", "0.0.0.0:8000", \
     "--workers", "2", \
     "--timeout", "120", \
     "--access-logfile", "-", \
     "--error-logfile", "-", \
     "owasp_demo.wsgi:application"]
