# Build context: backend/
FROM ghcr.io/astral-sh/uv:0.12.11-python3.12-trixie-slim@sha256:5c3dfb9213dc91565ee6a14ad42ebaf2821d25f1d18ebcbaf70c65a2dbc4a8c7 AS build
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project
COPY README.md LICENSE ./
COPY gatehold ./gatehold
RUN uv sync --locked --no-dev --no-editable

FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
RUN useradd --system --uid 10001 --create-home gatehold \
    && install -d -o gatehold -g gatehold -m 700 /data
COPY --from=build /app/.venv /app/.venv
ENV PATH=/app/.venv/bin:$PATH GATEHOLD_DATA_DIR=/data GATEHOLD_LOG_FORMAT=json
USER gatehold
VOLUME /data
EXPOSE 7470
HEALTHCHECK --interval=10s --timeout=6s --start-period=20s --retries=3 CMD ["gatehold", "status"]
CMD ["gatehold", "up"]
