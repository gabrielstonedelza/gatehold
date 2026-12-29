"""Compliance evidence reports (addendum 01, A13)."""

import stat
from datetime import date, timedelta

import pytest
from fastapi.testclient import TestClient

from gatehold.control import ReportType
from gatehold.governance import reports
from gatehold.store.models import Role, now
from tests.unit.people import person
from tests.unit.test_approvals import store_of
from tests.unit.test_exporters import attack
from tests.unit.test_inventory import Agent, client, tool

__all__ = ["client"]

KINDS = {
    name.removeprefix("_")
    for name in vars(reports.Evidence)
    if name.startswith("_") and not name.startswith("__")
}


def test_the_mappings_name_only_evidence_that_exists() -> None:
    frameworks = reports.mappings()["frameworks"]
    assert set(frameworks) == {"nist_ai_rmf", "iso_42001"}
    for framework in frameworks.values():
        ids = [control["id"] for control in framework["controls"]]
        assert len(ids) == len(set(ids)) > 10
        for control in framework["controls"]:
            assert control["evidence"] and set(control["evidence"]) <= KINDS, control["id"]
    nist = {c["group"] for c in frameworks["nist_ai_rmf"]["controls"]}
    assert nist == {"Govern", "Map", "Measure", "Manage"}


@pytest.mark.parametrize("kind", list(ReportType))
def test_every_report_is_generated_kept_and_read_again(
    client: TestClient, kind: ReportType
) -> None:
    attack(client)
    Agent(client, "cursor", "files").list_tools(tool("read"))
    viewer, analyst = person(client, Role.VIEWER), person(client, Role.ANALYST)
    today = now().date()
    wanted = {
        "type": kind.value,
        "start": (today - timedelta(days=30)).isoformat(),
        "end": today.isoformat(),
    }

    assert viewer.post("/api/reports", json=wanted).status_code == 403
    response = analyst.post("/api/reports", json=wanted)
    assert response.status_code == 201, response.text
    made = response.json()
    text = made["markdown"]
    assert text.startswith(f"# {reports.TITLES[kind]}\n")
    if kind is not ReportType.ACTIVITY:
        assert "does not show compliance by itself" in text
    assert made["period"] == f"{wanted['start']}..{wanted['end']}"

    (listed,) = viewer.get("/api/reports").json()
    assert listed["id"] == made["id"] and "markdown" not in listed
    assert viewer.get(f"/api/reports/{made['id']}").json()["markdown"] == text
    settings = client.app.state.settings  # type: ignore[attr-defined]
    (saved,) = (settings.data_dir / "reports").iterdir()
    assert stat.S_IMODE(saved.stat().st_mode) == 0o600

    expected = {
        ReportType.NIST_AI_RMF: ["## Govern", "### GOVERN 1.6: ", "agents and 2 MCP servers"],
        ReportType.ISO_42001: ["### A.6.2.8: AI system recording of event logs", "hash chain"],
        ReportType.OWASP_LLM: ["## LLM01:2026 Prompt Injection", "Detections in this period: 1"],
        ReportType.ATLAS_COVERAGE: ["| AML.T0051.001 |", "not covered by a simulation"],
        ReportType.ACTIVITY: [
            "1 agent made 1 tool call",
            "| claude-code | - | 1 | 0 | 0 |",
        ],
        ReportType.AGENT_REGISTER: ["| cursor | No owner |", "| Agent | Owner |"],
    }[kind]
    for part in expected:
        assert part in text, part


def test_odd_periods_are_refused(client: TestClient) -> None:
    analyst = person(client, Role.ANALYST)
    for start, end in (("2026-02-01", "2026-01-01"), ("2024-01-01", "2026-01-01")):
        wanted = {"type": "agent_register", "start": start, "end": end}
        assert analyst.post("/api/reports", json=wanted).status_code == 422
    assert analyst.get("/api/reports/nope").status_code == 404


def test_atlas_coverage_comes_from_the_latest_simulation(client: TestClient) -> None:
    analyst = person(client, Role.ANALYST)
    analyst.post("/api/simulations", json={"scenario": "GH-08"})
    store = store_of(client)
    period = reports.Period(date(2026, 1, 1), now().date())
    text = reports.generate(store, ReportType.ATLAS_COVERAGE, period)
    assert "| AML.T0074 | 8 | 8 | 0 | 0 | detected, not always blocked |" in text
    assert "0 of 8 scenarios blocked (0%)" in text
