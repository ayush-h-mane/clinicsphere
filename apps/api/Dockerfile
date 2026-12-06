FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN groupadd --system clinicsphere && useradd --system --gid clinicsphere --create-home clinicsphere

WORKDIR /srv/api
COPY pyproject.toml ./
COPY app ./app
COPY alembic.ini ./
COPY alembic ./alembic
COPY scripts ./scripts

RUN pip install --upgrade pip && pip install .

USER clinicsphere

# Single FastAPI container running 2-4 Uvicorn workers sharing ONE 32 MB tmpfs volume at /run/clinicsphere
# Binds strictly to internal app_net interface; trusts forwarded headers ONLY from Caddy (172.30.20.2)
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2", "--proxy-headers", "--forwarded-allow-ips", "172.30.20.2"]
