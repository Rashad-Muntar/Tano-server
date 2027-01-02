FROM ghcr.io/astral-sh/uv:0.13.10 AS uv

FROM node:24.12.0-alpine AS frontend
WORKDIR /build
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.14.2-slim
COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /app
ENV UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never PYTHONPATH=/app/src
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-install-project && useradd --uid 10001 --create-home tano
COPY alembic.ini ./
COPY alembic/ alembic/
COPY src/ src/
COPY tests/ tests/
COPY --from=frontend /build/dist frontend/dist
USER tano
