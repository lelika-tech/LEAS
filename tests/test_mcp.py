"""The read-only MCP interface over stdio."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys

import pytest

from leas import authority, mcp, service
from leas.models import LeasError
from leas.store import initialize


@pytest.fixture(autouse=True)
def _restore_agent_marker():
    # mcp.serve marks its own process as an agent; in-process tests must not leak that marker.
    saved = os.environ.get("LEAS_AGENT")
    yield
    if saved is None:
        os.environ.pop("LEAS_AGENT", None)
    else:
        os.environ["LEAS_AGENT"] = saved


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.delenv("LEAS_AGENT", raising=False)
    root = tmp_path / "app"
    root.mkdir()
    (root / "CHANGELOG.md").write_bytes(b"notes")
    state = tmp_path / "state"
    initialize(state, root.resolve())
    subprocess.run([sys.executable, "-m", "leas.cli", "--root", str(root), "--state", str(state), "audit"],
                   check=True, capture_output=True, timeout=60)
    return root.resolve(), state


def _exchange(root, state, messages: list[object | bytes]) -> tuple[dict, subprocess.CompletedProcess]:
    lines = b"".join(
        (m if isinstance(m, bytes) else json.dumps(m).encode()) + b"\n" for m in messages
    )
    result = subprocess.run(
        [sys.executable, "-m", "leas.cli", "--root", str(root), "--state", str(state), "mcp"],
        input=lines, capture_output=True, timeout=120,
    )
    responses = [json.loads(line) for line in result.stdout.splitlines()]
    return responses, result


def _call(identifier, name, arguments=None):
    params = {"name": name} if arguments is None else {"name": name, "arguments": arguments}
    return {"jsonrpc": "2.0", "id": identifier, "method": "tools/call", "params": params}


def test_stdio_session_answers_read_only_queries(project):
    root, state = project
    database = state / "observations.sqlite3"
    before = database.read_bytes()
    responses, result = _exchange(root, state, [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        _call(3, "status"), _call(4, "next"), _call(5, "gate"),
        _call(6, "findings", {"status": "all"}), _call(7, "doctor"),
        {"jsonrpc": "2.0", "id": "p", "method": "ping"},
    ])
    assert result.returncode == 0 and not result.stderr
    by_id = {r["id"]: r for r in responses}
    assert len(responses) == 8 and set(by_id) == {1, 2, 3, 4, 5, 6, 7, "p"}
    init = by_id[1]["result"]
    assert init["protocolVersion"] == "2025-03-26" and init["capabilities"] == {"tools": {"listChanged": False}}
    assert "untrusted" in init["instructions"]
    tools = by_id[2]["result"]["tools"]
    assert [t["name"] for t in tools] == ["status", "next", "gate", "findings", "doctor"]
    assert all(t["annotations"]["readOnlyHint"] and not t["annotations"]["destructiveHint"] for t in tools)
    for identifier in (3, 4, 5, 6, 7):
        payload = by_id[identifier]["result"]
        assert payload["isError"] is False
        assert json.loads(payload["content"][0]["text"]) == payload["structuredContent"]
    gate = by_id[5]["result"]["structuredContent"]
    cli_gate = subprocess.run(
        [sys.executable, "-m", "leas.cli", "--root", str(root), "--state", str(state), "gate"],
        capture_output=True, timeout=60,
    )
    assert cli_gate.returncode == 1 and json.loads(cli_gate.stdout) == gate
    assert gate["allowed"] is False and "LEAS-SEC-001" in gate["blockers"]
    pending = by_id[4]["result"]["structuredContent"]["next"]
    assert pending["requirement"]["acceptance_criteria"] and pending["requirement"]["required_evidence"]
    assert pending["verification_methods"]
    assert by_id[6]["result"]["structuredContent"]["findings"] == []
    assert by_id["p"]["result"] == {}
    assert database.read_bytes() == before


def test_protocol_errors_are_reported_without_stopping_the_server(project):
    root, state = project
    responses, result = _exchange(root, state, [
        b"{not json",
        b"\xff\xfe",
        [{"jsonrpc": "2.0", "id": 1, "method": "ping"}],
        {"jsonrpc": "1.0", "id": 2, "method": "ping"},
        {"jsonrpc": "2.0", "id": True, "method": "ping"},
        {"jsonrpc": "2.0", "id": 3, "method": "resources/list"},
        _call(4, "risk_accept", {"requirement_id": "LEAS-REL-001"}),
        _call(5, "findings", {"requirement_id": "x' OR 1=1"}),
        _call(6, "findings", {"status": "deleted"}),
        _call(7, "gate", {"force": True}),
        _call(8, "findings", {"requirement_id": "LEAS-NOPE-999"}),
        {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": []},
        {"jsonrpc": "2.0", "id": 10, "method": "ping"},
    ])
    assert result.returncode == 0
    codes = [(r.get("id"), r.get("error", {}).get("code")) for r in responses]
    assert codes == [
        (None, -32700), (None, -32700), (None, -32600), (None, -32600), (None, -32600),
        (3, -32601), (4, -32602), (5, -32602), (6, -32602), (7, -32602), (8, None), (9, -32602), (10, None),
    ]
    unknown = responses[10]["result"]
    assert unknown["isError"] is True and "does not exist" in unknown["content"][0]["text"]
    assert "x' OR 1=1" not in result.stdout.decode()


def test_tool_errors_do_not_expose_paths(tmp_path, monkeypatch):
    monkeypatch.delenv("LEAS_AGENT", raising=False)
    root = tmp_path / "secret-project-name"
    root.mkdir()
    responses, result = _exchange(root, tmp_path / "missing-state", [_call(1, "gate")])
    payload = responses[0]["result"]
    assert payload["isError"] is True and "run leas init" in payload["content"][0]["text"]
    assert "secret-project-name" not in result.stdout.decode()


def test_server_process_cannot_change_state(project, monkeypatch):
    root, state = project
    monkeypatch.delenv("LEAS_AGENT", raising=False)
    target = service.Target.resolve(root, state, 30)
    output = io.BytesIO()
    mcp.serve(target, io.BytesIO(json.dumps(_call(1, "gate")).encode() + b"\n"), output)
    assert json.loads(output.getvalue())["result"]["isError"] is False
    with pytest.raises(LeasError, match="LEAS_AGENT"):
        authority.require_operator()


def test_oversized_messages_are_discarded(project, monkeypatch):
    root, state = project
    monkeypatch.delenv("LEAS_AGENT", raising=False)
    monkeypatch.setattr(mcp, "MAX_LINE", 1024)
    target = service.Target.resolve(root, state, 30)
    oversized = b'{"jsonrpc":"2.0","id":1,"method":"ping","pad":"' + b"x" * 5000 + b'"}\n'
    ping = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}).encode() + b"\n"
    output = io.BytesIO()
    mcp.serve(target, io.BytesIO(oversized + b"\n" + ping + oversized.rstrip(b"\n")), output)
    responses = [json.loads(line) for line in output.getvalue().splitlines()]
    assert responses == [
        {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Message exceeds the size limit."}},
        {"jsonrpc": "2.0", "id": 2, "result": {}},
    ]


def test_notifications_never_receive_responses(project):
    root, state = project
    server = mcp.Server(service.Target.resolve(root, state, 30))
    assert server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert server.handle({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "gate"}}) is None
    unsupported = server.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                 "params": {"protocolVersion": "1999-01-01"}})
    assert unsupported["result"]["protocolVersion"] == mcp.PROTOCOL_VERSIONS[0]
