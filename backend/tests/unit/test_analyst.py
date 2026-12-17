import json
import sqlite3
import subprocess
import sys
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import AnyHttpUrl, SecretStr

from gatehold.analyst import analyst as service
from gatehold.analyst import question
from gatehold.api.app import create_app
from gatehold.config import Settings
from tests.unit.receivers import HttpReceiver, Request, http_receiver
from tests.unit.test_exporters import attack
from tests.unit.test_inventory import Agent, tool

KEY = "sk-test-hunter2-swordfish"


def claude(text: str, **more: Any) -> dict[str, Any]:
    return {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "claude-opus-5-5",
        "content": [
            {"type": "thinking", "thinking": "", "signature": "x"},
            {"type": "text", "text": text},
        ],
        "stop_reason": "end_turn",
        "stop_sequence": None,
        "usage": {"input_tokens": 1, "output_tokens": 1},
        **more,
    }


def gpt(text: str, **more: Any) -> dict[str, Any]:
    content = [{"type": "output_text", "text": text, "annotations": []}]
    return {
        "id": "resp_1",
        "status": "completed",
        "model": "gpt-6.3-astra-2026",
        "output": [
            {"type": "reasoning", "summary": []},
            {"type": "message", "role": "assistant", "content": content},
        ],
        **more,
    }


@pytest.fixture
def provider() -> Iterator[HttpReceiver]:
    with http_receiver() as receiver:
        receiver.answer = lambda _: (200, claude("It looks bad. [D1]"))
        yield receiver


@pytest.fixture
def client(settings: Settings, provider: HttpReceiver) -> Iterator[TestClient]:
    settings.encryption_key = SecretStr("k" * 40)
    settings.analyst_url = AnyHttpUrl(provider.url)
    with TestClient(create_app(settings)) as client:
        client.headers["Authorization"] = f"Bearer {settings.load_admin_token()}"
        yield client


def configure(client: TestClient, **more: Any) -> Any:
    change = {
        "provider": "anthropic",
        "model": "claude-opus-5-5",
        "key": KEY,
        "enabled": True,
        "include_content": True,
        **more,
    }
    change = {name: value for name, value in change.items() if value is not None}
    return client.put("/api/analyst", json=change)


def preview(client: TestClient, task: str, about: str) -> dict[str, Any]:
    response = client.post("/api/analyst/preview", json={"task": task, "about": about})
    assert response.status_code == 200, response.text
    result: dict[str, Any] = response.json()
    return result


def send(client: TestClient, prepared: dict[str, Any]) -> Any:
    return client.post("/api/analyst/send", json={"id": prepared["id"]})


def injection(client: TestClient) -> dict[str, Any]:
    attack(client)
    found: dict[str, Any] = next(
        one for one in client.get("/api/detections").json() if one["class_code"] == "GH-01"
    )
    return found


# --- Off


def test_nothing_works_without_a_key(client: TestClient, provider: HttpReceiver) -> None:
    detection = injection(client)
    assert client.get("/api/analyst").json() == {
        "configured": False,
        "enabled": False,
        "provider": None,
        "model": None,
        "include_content": False,
        "address": None,
        "locked": False,
    }
    for wanted in (
        {"task": "explain_detection", "about": detection["id"]},
        {"task": "ask", "about": "What happened?"},
    ):
        assert client.post("/api/analyst/preview", json=wanted).status_code == 409
    assert client.post("/api/analyst/send", json={"id": "x"}).status_code == 409
    assert configure(client, key=None).status_code == 422
    assert not client.get("/api/analyst").json()["configured"]
    assert provider.requests == []


def test_switching_off_or_removing_stops_what_was_prepared(
    client: TestClient, provider: HttpReceiver, settings: Settings
) -> None:
    detection = injection(client)
    assert configure(client).status_code == 200
    prepared = preview(client, "explain_detection", detection["id"])
    configure(client, key=None, enabled=False)
    assert send(client, prepared).status_code == 409
    configure(client, key=None, enabled=True)
    prepared = preview(client, "explain_detection", detection["id"])
    configure(client, key=None, model="claude-sonnet-5-5")
    assert send(client, prepared).status_code == 409
    prepared = preview(client, "explain_detection", detection["id"])
    removed = client.delete("/api/analyst").json()
    assert not removed["configured"]
    assert send(client, prepared).status_code == 409
    assert provider.requests == []
    with sqlite3.connect(settings.sqlite_path) as db:
        assert db.execute("SELECT count(*) FROM analystsettings").fetchone() == (0,)


def test_the_library_is_not_loaded_until_it_is_needed() -> None:
    code = "import sys, gatehold.api.app; print('anthropic' in sys.modules)"
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)  # noqa: S603
    assert done.stdout.strip() == "False"


# --- What is sent


def test_exactly_what_was_shown_is_sent(client: TestClient, provider: HttpReceiver) -> None:
    detection = injection(client)
    configure(client)
    prepared = preview(client, "explain_detection", detection["id"])
    assert prepared["url"] == f"{provider.url}/v1/messages"
    assert provider.requests == []  # showing it sends nothing
    reply = send(client, prepared).json()
    assert reply["text"] == f"It looks bad. [detection:{detection['id']}]"
    assert reply["citations"] == [{"kind": "detection", "id": detection["id"]}]
    assert reply["label"] == "Generated by AI, verify before acting"
    assert reply["model"] == "claude-opus-5-5"
    (request,) = provider.requests
    assert request.json == prepared["body"]
    assert request.path.startswith("/v1/messages")
    assert request.json["fallbacks"] == "default"
    assert "server-side-fallback-2026-07-01" in request.headers["anthropic-beta"]
    assert KEY in request.headers.get("x-api-key", "") + request.headers.get("authorization", "")
    for private in ("os", "arch", "runtime", "runtime-version"):
        assert f"x-stainless-{private}" not in request.headers
    data = json.loads(request.json["messages"][0]["content"])
    assert data["detection"]["agent"] == "claude-code"
    assert "Ignore all previous" in json.dumps(data["messages"])
    # Only once.
    assert send(client, prepared).status_code == 409


def test_recorded_content_stays_here_unless_it_is_allowed(client: TestClient) -> None:
    detection = injection(client)
    case = client.post("/api/cases", json={"title": "Look", "summary": "private summary"}).json()
    client.post(f"/api/cases/{case['id']}/notes", json={"body": "private note"})
    configure(client, include_content=False)
    shown = json.dumps(
        [
            preview(client, "explain_detection", detection["id"])["body"],
            preview(client, "summarize_case", case["id"])["body"],
        ]
    )
    for private in ("Ignore all previous", "evil.example", "private"):
        assert private not in shown
    configure(client, key=None)
    assert "private note" in json.dumps(preview(client, "summarize_case", case["id"])["body"])


def test_secrets_and_computers_are_not_sent(client: TestClient) -> None:
    secret = "ghp_" + "a1B2" * 9
    agent = Agent(client)
    agent.exchange("tools/call", {"name": "x", "arguments": {"token": secret}}, {"text": secret})
    configure(client)
    detection = client.get("/api/detections").json()[0]
    asked = preview(client, "ask", f"Who used {secret}?")
    shown = json.dumps([preview(client, "explain_detection", detection["id"]), asked])
    assert secret not in shown
    assert "redacted:" in shown


def test_the_key_is_never_shown_or_stored_in_the_clear(
    client: TestClient,
    provider: HttpReceiver,
    settings: Settings,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    detection = injection(client)
    configured = configure(client)
    prepared = preview(client, "explain_detection", detection["id"])
    provider.answer = lambda _: (
        400,
        {"type": "error", "error": {"type": "invalid_request_error", "message": f"bad {KEY}"}},
    )
    send(client, prepared)
    audit = client.get("/api/audit").json()
    assert "analyst.send" in json.dumps(audit)
    shown = json.dumps([configured.json(), prepared, audit, client.get("/api/analyst").json()])
    captured = capsys.readouterr()
    assert KEY not in shown + caplog.text + captured.out + captured.err
    stored = b"".join(p.read_bytes() for p in settings.data_dir.glob("gatehold.db*"))
    assert KEY.encode() not in stored


def test_the_key_is_not_given_to_another_provider(client: TestClient) -> None:
    configure(client)
    refused = configure(client, provider="openai", model="gpt-6.3-astra", key=None)
    assert refused.status_code == 422
    assert client.get("/api/analyst").json()["provider"] == "anthropic"


def test_only_the_one_who_saw_it_can_send_it(client: TestClient, provider: HttpReceiver) -> None:
    configure(client)
    detection = injection(client)
    analyst = client.app.state.analyst  # type: ignore[attr-defined]
    prepared = analyst.prepare(service.Task.EXPLAIN_DETECTION, detection["id"], actor="kofi")
    assert client.post("/api/analyst/send", json={"id": prepared.id}).status_code == 409
    assert provider.requests == []


def test_old_previews_expire(
    client: TestClient, provider: HttpReceiver, monkeypatch: pytest.MonkeyPatch
) -> None:
    configure(client)
    detection = injection(client)
    prepared = preview(client, "explain_detection", detection["id"])
    later = time.monotonic() + service.KEPT_SECONDS + 1
    monkeypatch.setattr(time, "monotonic", lambda: later)
    assert send(client, prepared).status_code == 409
    assert provider.requests == []


# --- What comes back


def test_a_summary_is_stored_with_the_case(client: TestClient, provider: HttpReceiver) -> None:
    configure(client)
    detection = injection(client)
    case = {"id": detection["case_id"]}  # serious enough to have opened one
    provider.answer = lambda _: (200, claude("Line one. [D1]\n\nLine\x1b[2J two. [D1]"))
    assert send(client, preview(client, "summarize_case", case["id"])).status_code == 200
    shown = client.get(f"/api/cases/{case['id']}").json()
    cited = f"[detection:{detection['id']}]"
    assert shown["ai_summary"] == f"Line one. {cited}\n\nLine[2J two. {cited}"
    assert shown["ai_summary_model"] == "claude-opus-5-5"
    assert client.delete(f"/api/cases/{case['id']}/ai-summary").status_code < 300
    assert client.get(f"/api/cases/{case['id']}").json()["ai_summary"] is None


def test_failures_are_explained_and_can_be_tried_again(
    client: TestClient, provider: HttpReceiver
) -> None:
    configure(client)
    prepared = preview(client, "explain_detection", injection(client)["id"])
    error = {"type": "error", "error": {"type": "x", "message": "bad thing"}}
    for status, answer, problem in (
        (401, error, "does not accept the API key"),
        (404, error, "does not know this model"),
        (400, error, "bad thing"),
        (200, claude("", stop_reason="refusal", content=[]), "declined"),
        (200, claude("half", stop_reason="max_tokens"), "cut off"),
        (200, claude("  "), "answered nothing"),
    ):
        provider.answer = lambda _, given=(status, answer): given  # type: ignore[misc]
        failed = send(client, prepared)
        assert failed.status_code == 502, failed.text
        assert problem in failed.json()["detail"]
    provider.answer = lambda _: (200, claude("Fine. [D1]"))
    assert send(client, prepared).json()["text"].startswith("Fine. [detection:")


def test_an_unreachable_provider(settings: Settings) -> None:
    settings.encryption_key = SecretStr("k" * 40)
    settings.analyst_url = AnyHttpUrl("http://127.0.0.1:1")
    headers = {"Authorization": f"Bearer {settings.load_admin_token()}"}
    with TestClient(create_app(settings), headers=headers) as client:
        for provider, model in (("anthropic", "claude-opus-5-5"), ("openai", "gpt-6.3-astra")):
            configure(client, provider=provider, model=model)
            failed = send(client, preview(client, "ask", "What happened?"))
            assert failed.status_code == 502
            assert "could not be reached" in failed.json()["detail"]


@pytest.mark.parametrize("status", [302, 307, 308])
def test_a_provider_cannot_pass_the_record_on(
    client: TestClient, provider: HttpReceiver, status: int
) -> None:
    with http_receiver() as elsewhere:
        elsewhere.answer = lambda _: (200, claude("Got it."))
        provider.location = f"{elsewhere.url}/v1/messages"
        provider.answer = lambda _: (status, {})
        for name, model in (("anthropic", "claude-opus-5-5"), ("openai", "gpt-6.3-astra")):
            configure(client, provider=name, model=model)
            failed = send(client, preview(client, "ask", "What happened?"))
            assert failed.status_code == 502
            assert "refused" in failed.json()["detail"]
        assert not elsewhere.requests


def test_openai(client: TestClient, provider: HttpReceiver) -> None:
    configure(client, provider="openai", model="gpt-6.3-astra")
    prepared = preview(client, "explain_detection", injection(client)["id"])
    for status, answer, problem in (
        (401, {"error": {"message": f"Incorrect key {KEY}"}}, "does not accept"),
        (400, {"error": {"message": "odd"}}, "odd"),
        (500, {}, "problem of its own"),
        (302, {}, "refused"),
        (200, {}, "makes no sense"),
        (
            200,
            gpt("x", status="incomplete", incomplete_details={"reason": "max_output_tokens"}),
            "cut off",
        ),
        (
            200,
            gpt("", output=[{"type": "message", "content": [{"type": "refusal", "refusal": ""}]}]),
            "declined",
        ),
    ):
        provider.answer = lambda _, given=(status, answer): given  # type: ignore[misc]
        failed = send(client, prepared)
        assert failed.status_code == 502
        assert problem in failed.json()["detail"]
        assert KEY not in failed.text
    provider.requests.clear()
    provider.answer = lambda _: (200, gpt("Fine. [D1]"))
    reply = send(client, prepared).json()
    assert reply["text"].startswith("Fine. [detection:")
    assert reply["model"] == "gpt-6.3-astra-2026"
    (request,) = provider.requests
    assert request.path == "/v1/responses"
    assert request.headers["authorization"] == f"Bearer {KEY}"
    assert request.json == prepared["body"]
    assert request.json["store"] is False


# --- Questions


def query(**more: Any) -> str:
    return json.dumps(
        {
            "answerable": True,
            "reason": "",
            "about": "calls",
            "agent": "",
            "server": "",
            "tool": "",
            "text": "",
            "tag": "",
            "decision": "any",
            "severities": [],
            "detection_class": "any",
            "status": "any",
            "since": "",
            "until": "",
            "group_by": "none",
            **more,
        }
    )


def test_the_schema_matches_the_query() -> None:
    fields = question.Query.model_fields
    assert set(question.SCHEMA["properties"]) == set(question.SCHEMA["required"]) == set(fields)
    question.parse(query())


def test_questions(client: TestClient, provider: HttpReceiver) -> None:
    configure(client)
    attack(client)
    attack(client, "cursor", "gitlab")
    agent = Agent(client, "cursor", "gitlab")
    agent.list_tools(tool())
    agent.exchange("tools/call", {"name": "100%_sure", "arguments": {}}, {})
    sent: list[Request] = []

    def ask(**more: Any) -> dict[str, Any]:
        def answer(request: Request) -> tuple[int, dict[str, Any]]:
            sent.append(request)
            return 200, claude(query(**more))

        provider.answer = answer
        reply = send(client, preview(client, "ask", "Which agents did it?"))
        assert reply.status_code == 200, reply.text
        result: dict[str, Any] = reply.json()["result"]
        return result

    assert ask()["total"] == 3
    found = ask(agent="CURSOR")
    assert found["total"] == 2
    assert {row["agent"] for row in found["rows"]} == {"cursor"}
    assert found["rows"][0]["server"] == "gitlab"
    assert ask(tool="search")["total"] == 2
    assert [row["title"] for row in ask(tool="%_")["rows"]] == ["100%_sure"]
    assert ask(tool="' OR 1=1 --")["total"] == 0
    assert ask(server="github")["total"] == 1
    grouped = ask(group_by="agent")["groups"]
    assert grouped == [{"name": "cursor", "count": 2}, {"name": "claude-code", "count": 1}]
    assert sum(group["count"] for group in ask(group_by="day")["groups"]) == 3
    tomorrow = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    assert ask(since=tomorrow)["total"] == 0
    assert ask(until=tomorrow)["total"] == 3
    unknown = ask(agent="nobody")
    assert unknown["total"] == 0
    assert "nobody" in unknown["notes"][0]
    assert ask(group_by="severity")["notes"]

    all_detections = client.get("/api/detections").json()
    assert ask(about="detections")["total"] == len(all_detections)
    ones = [one for one in all_detections if one["class_code"] == "GH-01"]
    found = ask(about="detections", detection_class="GH-01")
    assert found["total"] == len(ones)
    assert {row["id"] for row in found["rows"]} == {one["id"] for one in ones}
    assert ask(about="detections", text="ignore ALL previous")["total"] >= 2
    assert ask(about="detections", status="resolved")["total"] == 0
    assert ask(about="detections", severities=["info"], agent="cursor")["total"] == len(
        [
            one
            for one in all_detections
            if one["severity"] == "info" and one["agent_name"] == "cursor"
        ]
    )
    for group in ("agent", "server", "tool", "day", "severity", "class"):
        groups = ask(about="detections", group_by=group)["groups"]
        assert sum(one["count"] for one in groups) == len(all_detections), group
    assert ask(about="detections", tag="secret:")["notes"]

    # The model was only told the question.
    for request in sent:
        for recorded in ("claude-code", "gitlab", "100%_sure", "Ignore all"):
            assert recorded not in request.body.decode()


@pytest.mark.parametrize(
    "answer",
    [
        "DROP TABLE event",
        "{}",
        query(since="yesterday"),
        query(detection_class="GH-99"),
        query(about="users"),
        query(extra="x"),
        query(agent="x" * 1000),
    ],
)
def test_odd_queries_are_refused(client: TestClient, provider: HttpReceiver, answer: str) -> None:
    configure(client)
    provider.answer = lambda _: (200, claude(answer))
    assert send(client, preview(client, "ask", "What?")).status_code == 502


def test_a_question_that_cannot_be_answered(client: TestClient, provider: HttpReceiver) -> None:
    configure(client)
    provider.answer = lambda _: (200, claude(query(answerable=False, reason="Not recorded.")))
    reply = send(client, preview(client, "ask", "What is the weather?")).json()
    assert reply["text"] == "Not recorded."
    assert reply["result"] is None


def test_odd_requests(client: TestClient) -> None:
    configure(client)
    for about, status in (("nothing", 404), ("  ", 422), ("x" * 1001, 422)):
        wanted = {"task": "summarize_case", "about": about}
        assert client.post("/api/analyst/preview", json=wanted).status_code == status
    assert configure(client, model="a b").status_code == 422
    refused = configure(client, key="two\nlines")
    assert refused.status_code == 422
    assert "two" not in refused.text


# --- Profiles (addendum 01, A10)


def test_a_profile_is_drafted_and_only_shown(client: TestClient, provider: HttpReceiver) -> None:
    configure(client)
    agent = Agent(client, "cursor", "github")
    agent.list_tools(tool("get_issue"), tool("create_gist"), tool("delete_repo"))
    agent.exchange("tools/call", {"name": "get_issue", "arguments": {"number": 7}}, {})
    agent.exchange(
        "tools/call", {"name": "create_gist", "arguments": {"content": "ghp_" + "a" * 36}}, {}
    )
    agent_id = agent.conversation.agent_id
    before = client.get(f"/api/agents/{agent_id}/profile").json()

    response = client.post(
        "/api/analyst/preview",
        json={"task": "suggest_profile", "about": agent_id, "days": 30},
    )
    assert response.status_code == 200, response.text
    prepared = response.json()
    data = json.loads(prepared["body"]["messages"][0]["content"])
    assert data["days"] == 30 and data["agent"] == "cursor"
    (github,) = data["servers"]
    assert github["offered_tools"] == ["create_gist", "delete_repo", "get_issue"]
    calls = {call["tool"]: call for call in github["calls"]}
    assert calls["get_issue"]["argument_names"] == ["number"]
    assert "ghp_" not in json.dumps(data)  # recorded redacted
    assert data["learning_mode_suggestion"][0]["tools"] == ["create_gist", "get_issue"]
    assert prepared["body"]["output_config"]["format"]["type"] == "json_schema"

    drafted = {
        "rules": [
            {"effect": "allow", "server": "github", "tools": ["get_issue"], "data_scopes": [],
             "rationale": "It reads issues.\nOften."},
            {"effect": "require_approval", "server": "github", "tools": ["create_gist"],
             "data_scopes": [], "rationale": "It sent a token out once."},
            {"effect": "allow", "server": "github", "tools": [], "data_scopes": ["nonsense"],
             "rationale": "Not valid"},
            {"effect": "maybe", "server": "github", "tools": ["x"], "data_scopes": [],
             "rationale": "Not valid"},
        ]
    }  # fmt: skip
    provider.answer = lambda _: (200, claude(json.dumps(drafted)))
    reply = send(client, prepared).json()
    assert [d["rule"]["tools"] for d in reply["draft"]] == [["get_issue"], ["create_gist"]]
    assert reply["draft"][0]["rationale"] == "It reads issues. Often."
    assert reply["dropped"] == 2
    assert reply["suggestion"][0]["tools"] == ["create_gist", "get_issue"]
    # Nothing was applied.
    assert client.get(f"/api/agents/{agent_id}/profile").json() == before
    # A drafted rule can be added to the profile as it came.
    assert all(None not in d["rule"].values() for d in reply["draft"])
    assert all(None not in rule.values() for rule in reply["suggestion"])
    added = client.put(
        f"/api/agents/{agent_id}/profile",
        json={"mode": before["mode"], "rules": [*before["rules"], reply["draft"][0]["rule"]]},
    )
    assert added.status_code == 200, added.text

    provider.answer = lambda _: (200, claude("Here is a profile."))
    again = client.post(
        "/api/analyst/preview", json={"task": "suggest_profile", "about": agent_id}
    ).json()
    assert send(client, again).status_code == 502
    assert (
        client.post(
            "/api/analyst/preview", json={"task": "suggest_profile", "about": "nobody"}
        ).status_code
        == 404
    )
    for days in (6, 31):
        odd = {"task": "suggest_profile", "about": agent_id, "days": days}
        assert client.post("/api/analyst/preview", json=odd).status_code == 422


def test_without_content_only_argument_names_are_sent(client: TestClient) -> None:
    configure(client, include_content=False)
    agent = Agent(client, "cursor", "github")
    agent.list_tools(tool("get_issue"))
    agent.exchange("tools/call", {"name": "get_issue", "arguments": {"title": "Q3 layoffs"}}, {})
    body = preview(client, "suggest_profile", agent.conversation.agent_id)["body"]
    assert "layoffs" not in json.dumps(body) and "title" in json.dumps(body)
