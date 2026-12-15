"""The AI-BOM (addendum 01, A9) is valid CycloneDX 1.6, checked without the internet."""

import csv
import io
import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7
from sqlmodel import Session as DbSession
from sqlmodel import select
from typer.testing import CliRunner

from gatehold.cli import app
from gatehold.control import PinType
from gatehold.governance import aibom
from gatehold.store.models import McpServer, Role, ServerPin
from tests.unit.people import person
from tests.unit.test_approvals import store_of
from tests.unit.test_inventory import Agent, client, tool

__all__ = ["client"]

SCHEMAS = Path(__file__).parent.parent / "schemas" / "cyclonedx"


def validator() -> Draft7Validator:
    resources = []
    for path in SCHEMAS.glob("*.schema.json"):
        schema = json.loads(path.read_text())
        resource = Resource.from_contents(schema, default_specification=DRAFT7)
        # By file name, as the schemas refer to each other, and by their published ids.
        resources += [(path.name, resource), (schema["$id"], resource)]
    main = json.loads((SCHEMAS / "bom-1.6.SNAPSHOT.schema.json").read_text())
    return Draft7Validator(
        main,
        registry=Registry().with_resources(resources),
        format_checker=Draft7Validator.FORMAT_CHECKER,
    )


def errors(bom: dict[str, Any]) -> list[str]:
    return [f"{list(e.absolute_path)}: {e.message}" for e in validator().iter_errors(bom)]


def inventory(client: TestClient) -> None:
    store = store_of(client)
    Agent(client).list_tools(tool("search"), tool("=cmd()", "Starts like a formula"))
    Agent(client, "cursor", "files").list_tools(tool("read"))
    with DbSession(store.database) as db:
        (files,) = db.exec(select(McpServer).where(McpServer.name == "files"))
    with store._write() as db:
        db.add(
            ServerPin(
                server_id=files.id, pin_type=PinType.VERSION, pin_value="@acme/files-mcp@1.4.2"
            )
        )
        db.add(ServerPin(server_id=files.id, pin_type=PinType.BINARY_HASH, pin_value="ab" * 32))


def test_the_bom_is_valid_cyclonedx(client: TestClient) -> None:
    inventory(client)
    with DbSession(store_of(client).database) as db:
        bom = aibom.build(db)
    assert errors(bom) == []
    # Checked here, because the copy of the schema does not.
    assert (bom["$schema"], bom["specVersion"], bom["version"]) == (aibom.SCHEMA, "1.6", 1)

    agents = [c for c in bom["components"] if c["type"] == "application"]
    assert sorted(a["name"] for a in agents) == ["claude-code", "cursor"]
    props = {p["name"]: p["value"] for p in agents[0]["properties"]}
    assert props["gatehold:kind"] == "agent" and props["gatehold:profile_mode"] == "learning"
    (package,) = [c for c in bom["components"] if c["type"] == "library"]
    assert package["purl"] == "pkg:npm/%40acme/files-mcp@1.4.2"
    files = next(s for s in bom["services"] if s["name"] == "files")
    assert [t["name"] for t in files["services"]] == ["read"]
    assert {"name": "gatehold:pin.binary_hash.enforced", "value": "false"} in files["properties"]
    # Each agent depends on the servers it used.
    cursor = next(a for a in agents if a["name"] == "cursor")["bom-ref"]
    (uses,) = [d for d in bom["dependencies"] if d["ref"] == cursor]
    assert uses["dependsOn"] == [files["bom-ref"]]


def test_a_broken_bom_is_refused_by_the_schema() -> None:
    assert errors({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"name": "x"}]})


def test_export_as_json_and_csv(client: TestClient) -> None:
    inventory(client)
    assert person(client, Role.VIEWER).get("/api/aibom").status_code == 403
    analyst = person(client, Role.ANALYST)
    response = analyst.get("/api/aibom")
    assert response.headers["content-type"] == "application/vnd.cyclonedx+json"
    assert ".cdx.json" in response.headers["content-disposition"]
    assert errors(response.json()) == []

    response = analyst.get("/api/aibom?format=csv")
    rows = list(csv.DictReader(io.StringIO(response.text)))
    assert [row["kind"] for row in rows].count("mcp_tool") == 3
    (odd,) = [row for row in rows if row["name"].endswith("cmd()")]
    assert odd["name"] == "'=cmd()" and odd["server"] == "s"
    (files,) = [row for row in rows if row["name"] == "files"]
    assert files["pins"] == f"version=@acme/files-mcp@1.4.2; binary_hash={'ab' * 32}"


@pytest.mark.parametrize(
    ("args", "said"),
    [
        (["export", "aibom", "--format", "cef"], "The AI-BOM is written as cyclonedx or csv."),
        (["export", "cases", "--format", "csv"], "csv is only for the AI-BOM."),
    ],
)
def test_the_cli_refuses_formats_that_do_not_fit(
    args: list[str], said: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GATEHOLD_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("GATEHOLD_API_TOKEN", "x")
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 1 and said in result.output
