FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PUBLIC_DEMO_MODE=true \
    LLM_PROVIDER=cassette \
    RATE_LIMIT_READ_PER_MIN=60 \
    RATE_LIMIT_WRITE_PER_MIN=15 \
    MAX_REQUEST_BODY_BYTES=65536 \
    CORS_ALLOW_ORIGINS="https://www.eraykulkizaga.com,https://eraykulkizaga.com,https://triageledger.eraykulkizaga.com"

WORKDIR /app

RUN apt-get update && \
    apt-get install -y --no-install-recommends libgomp1 && \
    rm -rf /var/lib/apt/lists/* && \
    addgroup --gid 10001 appuser && \
    adduser --uid 10001 --gid 10001 --disabled-password --gecos "" appuser

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY data ./data
COPY evals ./evals
COPY docs ./docs

RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir . && \
    chown -R appuser:appuser /app

USER appuser

EXPOSE 8000

CMD ["sh", "-c", "uvicorn triageledger.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
