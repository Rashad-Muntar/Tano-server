FROM ghcr.io/astral-sh/uv:0.13.10 AS uv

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
USER tano
