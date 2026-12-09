# Saqr AI, one image for both roles: the API and the worker run the same code.
# The Next.js front end is already built and committed at apps/web/out, so the image needs no Node.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/app/packages/core
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml ./
RUN pip install --no-cache-dir "fastapi>=0.115" "uvicorn[standard]>=0.30" "pydantic>=2.7" \
    "celery>=5.4" "redis>=5.0" "httpx>=0.27" "numpy>=1.26" "psycopg2-binary>=2.9"

COPY packages ./packages
COPY apps/web/out ./apps/web/out
COPY config ./config

RUN useradd --create-home --uid 10001 saqr && mkdir -p /data /secrets \
    && chown -R saqr:saqr /data /secrets /app
USER saqr

ENV NAWA_SECRETS=/secrets/secrets.env
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
    CMD curl -fsS http://127.0.0.1:8000/api/openapi.json >/dev/null || exit 1

# default role: the API. The worker overrides the command (see docker-compose.yml).
CMD ["python3", "-m", "nawa_core.api.server", "--host", "0.0.0.0", "--port", "8000", "--db", "postgresql://saqr:saqr@postgres:5432/saqr"]
