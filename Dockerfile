FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AEGIS_DB_PATH=/data/aegis_ledger.db

WORKDIR /app
COPY pyproject.toml README.md ./
COPY aegis_llm ./aegis_llm

RUN pip install --no-cache-dir . && \
    mkdir -p /data && \
    useradd --system --create-home --shell /usr/sbin/nologin aegis && \
    chown -R aegis:aegis /app /data

USER aegis
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3)"

CMD ["aegis-llm", "serve", "--host", "0.0.0.0", "--port", "8080"]
