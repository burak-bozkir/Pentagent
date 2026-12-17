"""
Scheduled scans: spec validation and next-run math (schedules.py), the
/api/schedules routes, and real runs through the fake executor with the
run-to-run diff.
"""
import time
from datetime import datetime

import pytest

import schedules
from .test_findings import NMAP_OUTPUT

# Same host a week later: ftp closed, 8080 opened, ssh upgraded
NMAP_LATER = NMAP_OUTPUT.replace("21/tcp   open     ftp         vsftpd 2.3.4\n", "") \
    .replace("OpenSSH 8.9p1 Ubuntu 3ubuntu0.1", "OpenSSH 9.6p1 Ubuntu 3ubuntu13") \
    .replace("8443/tcp closed   https-alt", "8080/tcp open     http-proxy  Werkzeug httpd 3.0.1")

DAILY = {"type": "daily", "time": "03:00"}


# --------------------------------------------------------------------------- schedules.py
@pytest.mark.parametrize("raw, expected", [
    ({"type": "interval", "minutes": 60}, {"type": "interval", "minutes": 60}),
    ({"type": "daily", "time": "3:05"}, {"type": "daily", "time": "03:05"}),
    ({"type": "weekly", "day": 6, "time": "23:59"}, {"type": "weekly", "day": 6, "time": "23:59"}),
])
def test_spec_ok(raw, expected):
    assert schedules.normalize_spec(raw) == (expected, None)


@pytest.mark.parametrize("raw", [None, {}, {"type": "hourly"}, {"type": "interval", "minutes": 1},
                                 {"type": "interval", "minutes": "x"}, {"type": "daily", "time": "25:00"},
                                 {"type": "weekly", "time": "03:00"}, {"type": "weekly", "day": 7, "time": "03:00"}])
def test_spec_rejected(raw):
    spec, err = schedules.normalize_spec(raw)
    assert err and spec == {}


def test_once_spec():
    now = datetime(2026, 12, 14, 10, 0, 30)
    assert schedules.normalize_spec({"type": "once", "in_minutes": 180}, now) == \
        ({"type": "once", "at": "2026-12-14T13:00"}, None)
    assert schedules.normalize_spec({"type": "once", "at": "2026-12-15T09:15"}, now) == \
        ({"type": "once", "at": "2026-12-15T09:15"}, None)
    # a time with an offset is turned into the server's local time
    aware = datetime(2026, 12, 15, 9, 15).astimezone()
    assert schedules.normalize_spec({"type": "once", "at": aware.isoformat()}, now)[0]["at"] == "2026-12-15T09:15"
    for bad in ({"type": "once"}, {"type": "once", "at": "yarın"}, {"type": "once", "at": "2026-12-14T09:00"},
                {"type": "once", "in_minutes": 0}, {"type": "once", "at": "2028-01-01T00:00"}):
        assert schedules.normalize_spec(bad, now)[1], bad
    spec = {"type": "once", "at": "2026-12-14T13:00"}
    assert schedules.next_run(spec, now) == datetime(2026, 12, 14, 13, 0)
    assert schedules.next_run(spec, datetime(2026, 12, 14, 13, 0)) is None


def test_next_run():
    mon_10 = datetime(2026, 12, 14, 10, 0)            # a Monday
    assert schedules.next_run({"type": "interval", "minutes": 90}, mon_10) == datetime(2026, 12, 14, 11, 30)
    assert schedules.next_run({"type": "daily", "time": "12:00"}, mon_10) == datetime(2026, 12, 14, 12, 0)
    assert schedules.next_run({"type": "daily", "time": "10:00"}, mon_10) == datetime(2026, 12, 15, 10, 0)
    assert schedules.next_run({"type": "weekly", "day": 2, "time": "03:00"}, mon_10) == datetime(2026, 12, 16, 3, 0)
    assert schedules.next_run({"type": "weekly", "day": 0, "time": "09:00"}, mon_10) == datetime(2026, 12, 21, 9, 0)


def test_diff():
    a = {"ports": {"21/tcp": "ftp", "22/tcp": "ssh 8.9"},
         "findings": {"nmap|x": {"title": "x", "severity": "high"}}}
    b = {"ports": {"22/tcp": "ssh 9.6", "8080/tcp": "http"},
         "findings": {"nmap|y": {"title": "y", "severity": "high"}}}
    base = schedules.diff(None, a)
    assert base["baseline"] and not schedules.has_changes(base)
    d = schedules.diff(a, b)
    assert [p["port"] for p in d["new_ports"]] == ["8080/tcp"]
    assert [p["port"] for p in d["closed_ports"]] == ["21/tcp"]
    assert d["changed_ports"] == [{"port": "22/tcp", "before": "ssh 8.9", "after": "ssh 9.6"}]
    assert d["counts"]["new_high"] == 1 and d["counts"]["resolved_findings"] == 1
    assert schedules.has_changes(d)
    assert not schedules.has_changes(schedules.diff(a, a))


def test_snapshot_skips_count_summaries():
    snap = schedules.snapshot_from_findings("nmap", {"ports": [], "findings": [
        {"title": "5 açık port bulundu", "severity": "info"}, {"title": "FTP dışarıya açık", "severity": "medium"}]})
    assert [f["title"] for f in snap["findings"].values()] == ["FTP dışarıya açık"]


# --------------------------------------------------------------------------- API
def _create(client, **over):
    body = {"name": "Gece nmap", "kind": "tool", "tool": "nmap",
            "params": {"target": "10.0.0.5", "scan_type": "-sV"}, "schedule": DAILY, **over}
    return client.post("/api/schedules", json=body)


def _wait_idle(server, timeout=10):
    end = time.time() + timeout
    while server._running_schedules and time.time() < end:
        time.sleep(0.05)
    assert not server._running_schedules, "schedule run did not finish"


@pytest.fixture(autouse=True)
def _clean(server):
    yield
    with server.app.app_context():
        server.ScheduleRun.query.delete()
        server.ScanSchedule.query.delete()
        server.db.session.commit()


def test_create_list_update_delete(client, fake_exec):
    r = _create(client)
    assert r.status_code == 201, r.get_json()
    s = r.get_json()["schedule"]
    assert s["target"] == "10.0.0.5" and s["enabled"] and "T03:00:00" in s["next_run_at"]
    assert fake_exec.commands == []                     # validation is a dry run

    data = client.get("/api/schedules").get_json()
    assert data["count"] == 1 and "server_time" in data

    r = client.put(f"/api/schedules/{s['id']}", json={"enabled": False,
                                                       "schedule": {"type": "interval", "minutes": 30}})
    assert r.status_code == 200
    assert r.get_json()["schedule"]["enabled"] is False
    assert r.get_json()["schedule"]["schedule"] == {"type": "interval", "minutes": 30}

    assert client.delete(f"/api/schedules/{s['id']}").status_code == 200
    assert client.get(f"/api/schedules/{s['id']}").status_code == 404


@pytest.mark.parametrize("over, words", [
    ({"name": ""}, "name"),
    ({"tool": "metasploit"}, "Invalid tool"),
    ({"schedule": {"type": "interval", "minutes": 1}}, "minutes"),
    ({"params": {"scan_type": "-sV"}}, "Target"),                       # nmap without target
    ({"params": {"target": "10.0.0.5", "additional_args": "-oN /tmp/x"}}, "not allowed"),
    ({"kind": "cron"}, "kind"),
])
def test_create_rejects(client, fake_exec, over, words):
    r = _create(client, **over)
    assert r.status_code == 400
    assert words in r.get_json()["error"]


def test_recon_schedule_is_validated(client, fake_exec):
    r = client.post("/api/schedules", json={"name": "Recon", "kind": "recon", "schedule": DAILY,
                                            "params": {"target": "10.0.0.5", "steps": ["nmap", "nope"]}})
    assert r.status_code == 400
    r = client.post("/api/schedules", json={"name": "Recon", "kind": "recon", "schedule": DAILY,
                                            "params": {"target": "10.0.0.5", "steps": ["nmap"]}})
    assert r.status_code == 201


def test_runs_and_diff(client, server, fake_exec):
    sid = _create(client).get_json()["schedule"]["id"]

    fake_exec.stdout = NMAP_OUTPUT
    assert client.post(f"/api/schedules/{sid}/run").status_code == 202
    _wait_idle(server)
    fake_exec.stdout = NMAP_LATER
    client.post(f"/api/schedules/{sid}/run")
    _wait_idle(server)

    data = client.get(f"/api/schedules/{sid}").get_json()
    newest, first = data["runs"]
    assert first["status"] == "completed" and first["baseline"] and first["trigger"] == "manual"
    assert first["ref_id"]                                   # history id of the scan
    assert newest["status"] == "completed" and newest["changed"]
    d = newest["diff"]
    assert [p["port"] for p in d["new_ports"]] == ["8080/tcp"]
    assert [p["port"] for p in d["closed_ports"]] == ["21/tcp"]
    assert d["changed_ports"][0]["port"] == "22/tcp"
    assert data["schedule"]["last_status"] == "completed"
    assert len(fake_exec.commands) == 2 and fake_exec.commands[0].startswith("nmap -sV")


def test_failed_run_is_not_a_baseline(client, server, fake_exec):
    sid = _create(client).get_json()["schedule"]["id"]
    fake_exec.stdout, fake_exec.return_code = "", 1
    client.post(f"/api/schedules/{sid}/run")
    _wait_idle(server)
    run = client.get(f"/api/schedules/{sid}").get_json()["runs"][0]
    assert run["status"] == "failed" and run["diff"] is None


def test_run_now_conflict(client, server, fake_exec):
    sid = _create(client).get_json()["schedule"]["id"]
    server._running_schedules.add(sid)
    try:
        assert client.post(f"/api/schedules/{sid}/run").status_code == 409
    finally:
        server._running_schedules.discard(sid)


def test_due_schedules_run_once_and_move_on(client, server, fake_exec):
    sid = _create(client, schedule={"type": "interval", "minutes": 60}).get_json()["schedule"]["id"]
    with server.app.app_context():
        s = server.db.session.get(server.ScanSchedule, sid)
        s.next_run_at = datetime(2020, 1, 1)                 # long overdue
        server.db.session.commit()
    fake_exec.stdout = NMAP_OUTPUT
    now = datetime.now()
    assert len(server.run_due_schedules(now)) == 1
    _wait_idle(server)
    assert server.run_due_schedules(now) == []               # not due again until +60 min
    nxt = client.get(f"/api/schedules/{sid}").get_json()["schedule"]["next_run_at"]
    assert datetime.fromisoformat(nxt).replace(tzinfo=None) > now


def test_once_schedule_runs_once(client, server, fake_exec):
    r = _create(client, schedule={"type": "once", "in_minutes": 180})
    assert r.status_code == 201, r.get_json()
    s = r.get_json()["schedule"]
    assert s["schedule"]["type"] == "once" and s["next_run_at"] and not s["finished"]
    with server.app.app_context():
        server.db.session.get(server.ScanSchedule, s["id"]).next_run_at = datetime(2020, 1, 1)
        server.db.session.commit()
    fake_exec.stdout = NMAP_OUTPUT
    assert len(server.run_due_schedules()) == 1
    _wait_idle(server)
    assert server.run_due_schedules() == []                  # never again
    data = client.get(f"/api/schedules/{s['id']}").get_json()
    assert data["schedule"]["finished"] and data["schedule"]["next_run_at"] is None
    assert data["runs"][0]["status"] == "completed"
    # turning it back on does not bring a past time back
    client.put(f"/api/schedules/{s['id']}", json={"enabled": True})
    assert server.run_due_schedules() == []


def test_once_in_the_past_is_rejected(client, fake_exec):
    r = _create(client, schedule={"type": "once", "at": "2020-01-01T00:00"})
    assert r.status_code == 400 and "future" in r.get_json()["error"]


def test_disabled_schedule_does_not_run(client, server, fake_exec):
    sid = _create(client, enabled=False).get_json()["schedule"]["id"]
    with server.app.app_context():
        server.db.session.get(server.ScanSchedule, sid).next_run_at = datetime(2020, 1, 1)
        server.db.session.commit()
    assert server.run_due_schedules() == []


def test_recon_schedule_run(client, server, fake_exec, monkeypatch):
    monkeypatch.setattr(server.shutil, "which", lambda name: f"/usr/bin/{name}")
    sid = client.post("/api/schedules", json={
        "name": "Recon", "kind": "recon", "schedule": DAILY,
        "params": {"target": "10.0.0.5", "steps": [{"tool": "nmap", "args": "-sV"}]}}).get_json()["schedule"]["id"]
    fake_exec.stdout = NMAP_OUTPUT
    client.post(f"/api/schedules/{sid}/run")
    _wait_idle(server)
    run = client.get(f"/api/schedules/{sid}").get_json()["runs"][0]
    assert run["status"] == "completed" and run["baseline"], run
    assert run["counts"]["ports"] == 4


def test_tool_dry_run(client, fake_exec):
    r = client.post("/api/tools/nmap", json={"target": "10.0.0.5", "dry_run": True})
    assert r.status_code == 200 and r.get_json()["dry_run"] is True
    assert "nmap" in r.get_json()["command"] and fake_exec.commands == []
