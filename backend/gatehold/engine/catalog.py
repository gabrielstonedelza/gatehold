"""Loads the catalog of sensitive sources and external destinations."""

import ipaddress
import re
from fnmatch import fnmatch
from functools import cached_property
from importlib import resources
from pathlib import Path
from typing import Annotated, Self

import yaml
from pydantic import AfterValidator, BaseModel, ConfigDict


def _pattern(value: str) -> str:
    re.compile(value)
    return value


Pattern = Annotated[str, AfterValidator(_pattern)]


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Sources(_Section):
    paths: dict[str, Pattern]
    tools: dict[str, Pattern]
    tables: Pattern


class Sinks(_Section):
    email: Pattern
    chat: Pattern
    paste: Pattern
    repository: Pattern


class Catalog(_Section):
    internal_domains: list[str]
    internal_remotes: list[str]
    sources: Sources
    sinks: Sinks
    scopes: dict[str, list[str]] = {}
    """Data scopes for agent profiles, by name: patterns of tags."""

    @classmethod
    def load(cls, path: Path | None = None) -> Self:
        if path is None:
            text = resources.files("gatehold.engine").joinpath("catalog.yaml").read_text("utf-8")
        else:
            text = path.read_text("utf-8")
        return cls.model_validate(yaml.safe_load(text))

    @cached_property
    def _paths(self) -> list[tuple[str, re.Pattern[str]]]:
        return [(k, re.compile(v, re.IGNORECASE)) for k, v in self.sources.paths.items()]

    @cached_property
    def _tools(self) -> list[tuple[str, re.Pattern[str]]]:
        return [(k, re.compile(v, re.IGNORECASE)) for k, v in self.sources.tools.items()]

    @cached_property
    def _tables(self) -> re.Pattern[str]:
        return re.compile(self.sources.tables, re.IGNORECASE)

    @cached_property
    def _sinks(self) -> list[tuple[str, re.Pattern[str]]]:
        return [(k, re.compile(v, re.IGNORECASE)) for k, v in self.sinks.model_dump().items()]

    def source_path(self, path: str) -> str | None:
        path = path.strip("'\"").replace("\\", "/").removeprefix("file://").rstrip("/")
        if len(path) > 500:
            return None
        return next((kind for kind, pattern in self._paths if pattern.search(path)), None)

    def source_tool(self, name: str) -> str | None:
        return next((kind for kind, pattern in self._tools if pattern.search(name)), None)

    def sensitive_table(self, name: str) -> bool:
        return bool(self._tables.search(name.strip('`"[]')))

    def sink_tool(self, name: str) -> str | None:
        return next((kind for kind, pattern in self._sinks if pattern.search(name)), None)

    def is_external(self, host: str) -> bool:
        host = host.lower().strip("[].")
        try:
            return ipaddress.ip_address(host).is_global
        except ValueError:
            return "." in host and not any(fnmatch(host, name) for name in self.internal_domains)

    def is_external_remote(self, remote: str) -> bool:
        return not any(known.lower() in remote.lower() for known in self.internal_remotes)
