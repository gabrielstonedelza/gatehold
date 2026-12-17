"""Logging setup. Everything goes to stderr: in stdio proxy mode stdout carries MCP traffic."""

import contextlib
import logging
import sys
from collections.abc import Iterator
from contextvars import ContextVar
from typing import Any

import structlog

from gatehold.config import Settings

_QUIET: ContextVar[bool] = ContextVar("gatehold_quiet", default=False)


@contextlib.contextmanager
def quiet() -> Iterator[None]:
    """Logs nothing here: a simulation's detections and audit entries are not real."""
    token = _QUIET.set(True)
    try:
        yield
    finally:
        _QUIET.reset(token)


def _drop_quiet(_: Any, __: str, event: Any) -> Any:
    if _QUIET.get():
        raise structlog.DropEvent
    return event


def configure_logging(settings: Settings) -> None:
    shared: list[structlog.types.Processor] = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
    ]
    renderers: list[structlog.types.Processor] = (
        [structlog.processors.format_exc_info, structlog.processors.JSONRenderer()]
        if settings.log_format == "json"
        # Plain tracebacks: the rich ones print local variables, which may hold raw secrets.
        else [
            structlog.dev.ConsoleRenderer(
                colors=sys.stderr.isatty(), exception_formatter=structlog.dev.plain_traceback
            )
        ]
    )

    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(
        structlog.stdlib.ProcessorFormatter(
            foreign_pre_chain=shared,
            processors=[structlog.stdlib.ProcessorFormatter.remove_processors_meta, *renderers],
        )
    )
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(settings.log_level.upper())

    # Logs every request at info level, including the full URL.
    logging.getLogger("httpx2").setLevel(logging.WARNING)
    # These two would log whole requests and headers at debug level.
    logging.getLogger("anthropic").setLevel(logging.WARNING)
    logging.getLogger("httpcore2").setLevel(logging.WARNING)

    structlog.configure(
        processors=[_drop_quiet, *shared, structlog.stdlib.ProcessorFormatter.wrap_for_formatter],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
    )
