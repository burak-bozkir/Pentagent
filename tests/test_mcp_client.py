"""
MCP client waits: a tool call must answer before the MCP client gives up
(Claude's device bridge drops a call after 140 s), returning the scan_id of a
scan that is still running instead of hanging.
"""
import pytest

mcp_server = pytest.importorskip("mcp_server")
KaliToolsClient = mcp_server.KaliToolsClient


def test_default_wait_stays_below_bridge_limit():
    assert KaliToolsClient("http://x").max_wait <= 120


def test_max_wait_never_exceeds_request_timeout():
    assert KaliToolsClient("http://x", timeout=300, max_wait=999).max_wait == 285
    assert KaliToolsClient("http://x", timeout=60, max_wait=100).max_wait == 45


def test_run_scan_waits_max_wait(monkeypatch):
    client = KaliToolsClient("http://x", max_wait=42)
    monkeypatch.setattr(client, "safe_post", lambda ep, body: {"async": True, "scan_id": "s1"})
    seen = {}
    monkeypatch.setattr(client, "wait_scan", lambda sid, budget: seen.update(sid=sid, budget=budget))
    client.run_scan("api/tools/nikto", {"target": "10.0.0.5"})
    assert seen == {"sid": "s1", "budget": 42}


def test_still_running_returns_scan_id(monkeypatch):
    client = KaliToolsClient("http://x")
    monkeypatch.setattr(client, "safe_get", lambda ep, params=None: {
        "status": "running", "command": "nikto -h 10.0.0.5", "elapsed": 5, "timeout": 1800})
    out = client.wait_scan("s1", budget=0)
    assert out["status"] == "running" and out["scan_id"] == "s1"
    assert "scan_status('s1'" in out["message"]


def test_schedule_tools_are_registered():
    import asyncio
    mcp = mcp_server.setup_mcp_server(KaliToolsClient("http://x"))
    names = {t.name for t in asyncio.run(mcp.list_tools())}
    assert {"schedule_create", "schedule_list", "schedule_status",
            "schedule_run", "schedule_delete"} <= names


def test_schedule_create_builds_the_request(monkeypatch):
    import asyncio
    client = KaliToolsClient("http://x")
    sent = {}
    monkeypatch.setattr(client, "safe_post", lambda ep, body: sent.update(ep=ep, body=body) or {"success": True})
    mcp = mcp_server.setup_mcp_server(client)
    asyncio.run(mcp.call_tool("schedule_create", {"name": "n", "tool": "recon", "schedule_type": "weekly",
                                                  "time_of_day": "04:30", "weekday": 2,
                                                  "params": {"target": "10.0.0.5", "steps": ["nmap"]}}))
    assert sent["ep"] == "api/schedules"
    assert sent["body"]["kind"] == "recon" and "tool" not in sent["body"]
    assert sent["body"]["schedule"] == {"type": "weekly", "time": "04:30", "day": 2}
    asyncio.run(mcp.call_tool("schedule_create", {"name": "n", "tool": "nmap", "schedule_type": "once",
                                                  "minutes": 180, "params": {"target": "10.0.0.5"}}))
    assert sent["body"]["schedule"] == {"type": "once", "in_minutes": 180}
    assert sent["body"]["tool"] == "nmap"


def test_wordlist_list_asks_the_server(monkeypatch):
    import asyncio
    client = KaliToolsClient("http://x")
    seen = {}
    monkeypatch.setattr(client, "safe_get", lambda ep, params=None: seen.update(ep=ep, **params) or {"success": True})
    mcp = mcp_server.setup_mcp_server(client)
    asyncio.run(mcp.call_tool("wordlist_list", {"kind": "web", "query": "raft", "limit": 999}))
    assert seen == {"ep": "api/wordlists", "kind": "web", "q": "raft", "limit": 100, "wait": 5}
