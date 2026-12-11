# Saqr AI, one image for both roles: the API and the worker run the same code.
# The Next.js front end is already built and committed at apps/web/out, so the image needs no Node.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/app/packages/core:/app/vendor/scopeproof
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

# the project itself is the dependency list: pyproject carries the runtime deps (including the
# YAML/PDF/DOCX loaders the skills and the document tools crash without at first use). A pinned
# duplicate list here drifted once already; it does not get a second life.
COPY pyproject.toml README.md ./
COPY packages ./packages
RUN pip install --no-cache-dir .

# the security engine is part of the runtime: thirteen platform modules import scopeproof, and an
# image without it boots to a dashboard that cannot run the one job the platform exists for.
COPY vendor ./vendor
COPY apps/web/out ./apps/web/out
COPY config ./config
# the methodology chain is runtime data: the chain API loads data/chains/phases at the
# first walk, and an image without it refuses every /api/chain/start with a load error.
COPY data/chains ./data/chains
# the knowledge base is runtime data too: the CVE/CWE store the kb tools and the
# research tools read; without it every /api/kb answer is a 404 the code then has
# to explain to the user instead of a record it could have shown.
COPY data/knowledge ./data/knowledge
# the runnable skills are runtime code-as-data: the skill tool and /api/skills load
# them from skills/runnable; an image without them runs a brain with no hands.
COPY skills/runnable ./skills/runnable

RUN useradd --create-home --uid 10001 saqr && mkdir -p /data /secrets \
    && chown -R saqr:saqr /data /secrets /app
USER saqr

ENV NAWA_SECRETS=/secrets/secrets.env
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
    CMD curl -fsS http://127.0.0.1:8000/api/openapi.json >/dev/null || exit 1

# default role: the API. The worker overrides the command (see docker-compose.yml). Both roles read
# SAQR_DB_URL / SAQR_RUNS_DB from the compose file, so every store lands on Postgres together
# instead of a run registry waking up on a SQLite file inside this container's own filesystem.
CMD ["python3", "-m", "nawa_core.api.server", "--host", "0.0.0.0", "--port", "8000", "--db", "postgresql://saqr:saqr@postgres:5432/saqr"]
