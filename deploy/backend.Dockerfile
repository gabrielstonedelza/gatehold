# Build context: backend/
FROM ghcr.io/astral-sh/uv:0.13.15-python3.12-trixie-slim@sha256:aaa014c13a1440b307ca45e18a8e70258f3045b48ca5f54ad29b90bd83446eb2 AS build
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project
COPY README.md LICENSE ./
COPY gatehold ./gatehold
RUN uv sync --locked --no-dev --no-editable

FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
RUN useradd --system --uid 10001 --create-home gatehold \
    && install -d -o gatehold -g gatehold -m 700 /data
COPY --from=build /app/.venv /app/.venv
ENV PATH=/app/.venv/bin:$PATH GATEHOLD_DATA_DIR=/data GATEHOLD_LOG_FORMAT=json
USER gatehold
VOLUME /data
EXPOSE 7470
HEALTHCHECK --interval=10s --timeout=6s --start-period=20s --retries=3 CMD ["gatehold", "status"]
CMD ["gatehold", "up"]
