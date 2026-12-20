# syntax=docker/dockerfile:1.7

FROM oven/bun:1.4.4-slim AS web-builder
WORKDIR /src/web
COPY web/package.json web/bun.lock ./
RUN bun install --frozen-lockfile
COPY web/ ./
RUN bun run build

FROM python:3.12-slim-bookworm AS py-builder
COPY --from=ghcr.io/astral-sh/uv:0.13.8 /uv /uvx /bin/
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN uv sync --locked --no-dev --no-editable

FROM python:3.12-slim-bookworm AS runtime
WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 fleet \
    && useradd --uid 1000 --gid 1000 --home-dir /data --no-create-home --shell /usr/sbin/nologin fleet \
    && mkdir -p /data \
    && chown 1000:1000 /data \
    && chmod 700 /data

COPY --from=py-builder /app/.venv /app/.venv
COPY --from=web-builder /src/web/dist /app/web/dist

ENV PATH="/app/.venv/bin:$PATH" \
    HOMELAB_FLEET_DATA_DIR="/data" \
    HOMELAB_FLEET_STATIC_DIR="/app/web/dist" \
    PYTHONUNBUFFERED=1

USER 1000:1000
EXPOSE 8780
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8780/api/health', timeout=3)"]

ENTRYPOINT ["homelab-fleet"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8780", "--no-local-operator"]
