FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY aegis_llm ./aegis_llm

RUN pip install --no-cache-dir .

ENV AEGIS_DB_PATH=/data/aegis_ledger.db
EXPOSE 8080

CMD ["aegis-llm", "serve", "--host", "0.0.0.0", "--port", "8080"]
